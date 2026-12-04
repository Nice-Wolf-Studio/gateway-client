"""Pure (no I/O) half of the client: what the service declares, the frames
it sends, reply shaping and reconnect backoff.

Service contract version 2 (mcp-gateway `development`, `gateway/contract.py`
and `gateway/protocol.py`; docs/spec.md Interface): the `register` frame is
`{type, contract_version: 2, service, credential, public_key,
accepts_caller: true, tools, resources}`, plus the optional `instructions`,
`prompts`, `node` and `node_priority` (additive; sent only when the service
gives them, so a frame without them is unchanged). Version 2 has no `roles` or
`roles_version`; the gateway refuses a version 1 registration with
`unsupported_contract`. There is no legacy (pre-contract) protocol.
"""

from __future__ import annotations

import copy
import json
import random
import re
from dataclasses import dataclass
from typing import Any, Callable, Iterable

import jsonschema

CONTRACT_VERSION = 2

RETRY_CAP_SECONDS = 30.0      # backoff cap after a dropped connection
REJECTED_CAP_SECONDS = 300.0  # backoff cap after `rejected`
BASE_DELAY_SECONDS = 1.0
# The gateway closes a connection with this code when a newer registration of
# the same service replaced it (e.g. a deploy running old and new side by
# side). Reconnecting at once would supersede the new instance back.
SUPERSEDED_CLOSE_CODE = 4001


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value) and value == value.strip()


def _check_json_serializable(label: str, value: Any) -> None:
    try:
        json.dumps(value, allow_nan=False)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{label} must be RFC 8259 JSON-serializable: {exc}") from None


def _reject_nonfinite(token: str) -> Any:
    raise ValueError(f"non-standard JSON constant {token!r} is not allowed")


def loads_strict(raw: str | bytes) -> Any:
    """Parse RFC 8259 JSON, rejecting NaN, Infinity, and -Infinity."""
    return json.loads(raw, parse_constant=_reject_nonfinite)


ANNOTATION_HINTS = ("readOnlyHint", "destructiveHint", "idempotentHint", "openWorldHint")


def _check_annotations(i: int, annotations: Any) -> None:
    """A tool's optional MCP `annotations`, checked like the gateway does: an
    object whose hints, when present, are booleans."""
    if not isinstance(annotations, dict):
        raise ValueError(f"tools[{i}] annotations must be an object")
    for hint in ANNOTATION_HINTS:
        if hint in annotations and not isinstance(annotations[hint], bool):
            raise ValueError(f"tools[{i}] annotations.{hint} must be a boolean")


# Multi-node services: several processes register the same service, each
# under its own node name (same credential and key pair). The gateway's rule.
NODE_NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,31}")
MIN_NODE_PRIORITY = 0
MAX_NODE_PRIORITY = 1000
DEFAULT_NODE_PRIORITY = 100  # the gateway's default when `node_priority` is absent
# A tool's `_meta` key naming the argument whose `"<node>:<rest>"` value lets
# the gateway route a call to that node (the argument is forwarded unchanged).
ROUTE_ARG_META = "wolf/route_arg"


def check_node(node: Any) -> str:
    """A node name: `[a-z0-9][a-z0-9-]{0,31}`. Raises ValueError."""
    if not isinstance(node, str) or NODE_NAME.fullmatch(node) is None:
        raise ValueError(f"node must match [a-z0-9][a-z0-9-]{{0,31}} (got {node!r})")
    return node


def check_node_priority(priority: Any) -> int:
    """A node priority: an int from 0 to 1000 (lower is preferred). Raises
    ValueError."""
    if isinstance(priority, bool) or not isinstance(priority, int):
        raise ValueError(f"node_priority must be an integer (got {priority!r})")
    if not MIN_NODE_PRIORITY <= priority <= MAX_NODE_PRIORITY:
        raise ValueError(f"node_priority must be from {MIN_NODE_PRIORITY} to "
                         f"{MAX_NODE_PRIORITY} (got {priority})")
    return priority


def _check_meta(i: int, tool: dict[str, Any]) -> None:
    """A tool's optional `_meta`: an object; its `wolf/route_arg`, when
    present, names a property of the tool's inputSchema."""
    meta = tool["_meta"]
    if not isinstance(meta, dict):
        raise ValueError(f"tools[{i}] _meta must be an object")
    if ROUTE_ARG_META in meta:
        arg = meta[ROUTE_ARG_META]
        props = tool["inputSchema"].get("properties")
        if not _nonempty_str(arg):
            raise ValueError(f"tools[{i}] _meta.{ROUTE_ARG_META} must be a non-empty string")
        if not (isinstance(props, dict) and arg in props):
            raise ValueError(f"tools[{i}] _meta.{ROUTE_ARG_META} {arg!r} is not a "
                             "property of its inputSchema")


# Server instructions: at most this many characters (the gateway's own cap,
# `gateway/contract.py` MAX_INSTRUCTIONS_CHARS).
MAX_INSTRUCTIONS_CHARS = 8192

PROMPT_ROLES = ("user", "assistant")
# A prompt argument name, and a `{{name}}` placeholder in a message text.
ARGUMENT_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
PLACEHOLDER = re.compile(r"\{\{\s*([A-Za-z_][A-Za-z0-9_]*)\s*\}\}")


def prompt_prefix(service: str) -> str:
    """Every prompt name of `service` starts with `<service>_`."""
    return f"{service}_"


def _check_instructions(instructions: Any) -> str | None:
    """Optional server instructions: a string of at most
    MAX_INSTRUCTIONS_CHARS characters; blank counts as none."""
    if instructions is None:
        return None
    if not isinstance(instructions, str):
        raise ValueError("instructions must be a string")
    if len(instructions) > MAX_INSTRUCTIONS_CHARS:
        raise ValueError(f"instructions must be at most {MAX_INSTRUCTIONS_CHARS} "
                         f"characters (got {len(instructions)})")
    return instructions if instructions.strip() else None


def _check_prompt(i: int, prompt: Any, prefix: str) -> None:
    """One MCP prompt, checked like the gateway does: `{name, description,
    arguments?, messages}`. The name starts with the service prefix; each
    argument is `{name, description?, required?}`; each message is
    `{role: user|assistant, content: {type: "text", text}}`, whose `{{arg}}`
    placeholders name declared arguments."""
    if not (isinstance(prompt, dict) and _nonempty_str(prompt.get("name"))
            and isinstance(prompt.get("description"), str)
            and isinstance(prompt.get("messages"), list) and prompt["messages"]):
        raise ValueError(f"prompts[{i}] needs name, description and messages")
    name = prompt["name"]
    if not (name.startswith(prefix) and len(name) > len(prefix)):
        raise ValueError(f"prompts[{i}] name {name!r} must start with {prefix!r}")
    arguments = prompt.get("arguments", [])
    if not isinstance(arguments, list):
        raise ValueError(f"prompts[{i}] arguments must be a list")
    declared: set[str] = set()
    for j, arg in enumerate(arguments):
        where = f"prompts[{i}] arguments[{j}]"
        if not (isinstance(arg, dict) and isinstance(arg.get("name"), str)
                and ARGUMENT_NAME.fullmatch(arg["name"])):
            raise ValueError(f"{where} needs a name of letters, digits and _")
        if "description" in arg and not isinstance(arg["description"], str):
            raise ValueError(f"{where} description must be a string")
        if "required" in arg and not isinstance(arg["required"], bool):
            raise ValueError(f"{where} required must be a boolean")
        if arg["name"] in declared:
            raise ValueError(f"prompts[{i}] argument {arg['name']!r} declared twice")
        declared.add(arg["name"])
    for j, msg in enumerate(prompt["messages"]):
        content = msg.get("content") if isinstance(msg, dict) else None
        if not (isinstance(msg, dict) and msg.get("role") in PROMPT_ROLES
                and isinstance(content, dict) and content.get("type") == "text"
                and isinstance(content.get("text"), str)):
            raise ValueError(f"prompts[{i}] messages[{j}] needs role user or assistant "
                             "and text content {type: text, text}")
        for placeholder in PLACEHOLDER.findall(content["text"]):
            if placeholder not in declared:
                raise ValueError(f"prompts[{i}] messages[{j}] placeholder "
                                 f"{placeholder!r} is not a declared argument")


@dataclass(frozen=True)
class Declaration:
    """What a service declares: its tools, resources, prompts and server
    instructions. Validated on construction with the gateway's own section
    6.1 rules (`gateway/contract.py` `_validate_tools` /
    `_validate_resources` / `_validate_prompts` / `_validate_instructions`),
    so a mistake fails at start instead of as a `rejected` loop."""

    tools: tuple[dict[str, Any], ...]
    resources: tuple[dict[str, Any], ...]
    prompts: tuple[dict[str, Any], ...] = ()
    instructions: str | None = None

    @classmethod
    def build(cls, tools: Iterable[dict], resources: Iterable[dict] = (), *,
              prompts: Iterable[dict] = (), instructions: str | None = None,
              service: str | None = None) -> "Declaration":
        """`service` is the service's name; it is needed (to check the
        `<service>_` prefix) only when there are prompts."""
        tools = [copy.deepcopy(t) for t in tools]
        resources = [copy.deepcopy(r) for r in resources]
        prompts = [copy.deepcopy(p) for p in prompts]
        tool_names: set[str] = set()
        for i, tool in enumerate(tools):
            if not (isinstance(tool, dict) and _nonempty_str(tool.get("name"))
                    and isinstance(tool.get("description"), str)
                    and isinstance(tool.get("inputSchema"), dict)):
                raise ValueError(f"tools[{i}] needs name, description and inputSchema")
            _check_json_serializable(f"tools[{i}]", tool)
            try:
                validator = jsonschema.validators.validator_for(tool["inputSchema"])
                validator.check_schema(tool["inputSchema"])
            except (jsonschema.SchemaError, TypeError, ValueError) as exc:
                raise ValueError(f"tools[{i}] inputSchema is invalid: {exc}") from None
            if "annotations" in tool:
                _check_annotations(i, tool["annotations"])
            if "_meta" in tool:
                _check_meta(i, tool)
            if tool["name"] in tool_names:
                raise ValueError(f"tool {tool['name']!r} declared twice")
            tool_names.add(tool["name"])
        uris: set[str] = set()
        for i, res in enumerate(resources):
            if not (isinstance(res, dict) and _nonempty_str(res.get("uri"))
                    and isinstance(res.get("name"), str)
                    and isinstance(res.get("mimeType"), str)
                    and isinstance(res.get("description"), str)):
                raise ValueError(f"resources[{i}] needs uri, name, mimeType and description")
            _check_json_serializable(f"resources[{i}]", res)
            if res["uri"] in uris:
                raise ValueError(f"resource {res['uri']!r} declared twice")
            uris.add(res["uri"])
        if prompts and not _nonempty_str(service):
            raise ValueError("prompts need the service name, to check their prefix")
        prompt_names: set[str] = set()
        for i, prompt in enumerate(prompts):
            _check_prompt(i, prompt, prompt_prefix(service or ""))
            _check_json_serializable(f"prompts[{i}]", prompt)
            if prompt["name"] in prompt_names:
                raise ValueError(f"prompt {prompt['name']!r} declared twice")
            prompt_names.add(prompt["name"])
        return cls(tuple(tools), tuple(resources), tuple(prompts),
                   _check_instructions(instructions))

    # --- lookups -----------------------------------------------------------------

    @property
    def tool_names(self) -> frozenset[str]:
        return frozenset(t["name"] for t in self.tools)

    def tool(self, name: str) -> dict[str, Any] | None:
        return next((t for t in self.tools if t["name"] == name), None)

    def resource(self, uri: str) -> dict[str, Any] | None:
        return next((r for r in self.resources if r["uri"] == uri), None)

    # --- frames ------------------------------------------------------------------

    def register(self, service: str, credential: str, public_key: str, *,
                 node: str | None = None,
                 node_priority: int | None = None) -> dict[str, Any]:
        """The contract v2 `register` frame. `instructions` and `prompts` are
        included only when declared, `node` only when given and
        `node_priority` only with a node (absent = the gateway's default,
        100). Raises ValueError on a bad node or priority."""
        if node is None and node_priority is not None:
            raise ValueError("node_priority needs a node")
        if node is not None:
            check_node(node)
        if node_priority is not None:
            check_node_priority(node_priority)
        frame = {
            "type": "register",
            "contract_version": CONTRACT_VERSION,
            "service": service,
            "credential": credential,
            "public_key": public_key,
            "accepts_caller": True,
            "tools": list(self.tools),
            "resources": list(self.resources),
        }
        if self.instructions is not None:
            frame["instructions"] = self.instructions
        if self.prompts:
            frame["prompts"] = list(self.prompts)
        if node is not None:
            frame["node"] = node
            if node_priority is not None:
                frame["node_priority"] = node_priority
        return frame


# --- reply shaping ----------------------------------------------------------------

class ToolResult:
    """A tool execution's result: MCP content blocks (or raw value) and an
    optional `is_error` flag (default False)."""

    def __init__(self, content: Any = None, *, is_error: bool = False,
                 isError: bool | None = None) -> None:
        self.content = content if content is not None else []
        self.is_error = bool(isError if isError is not None else is_error)

    @property
    def isError(self) -> bool:
        return self.is_error

    def __repr__(self) -> str:
        return f"ToolResult(content={self.content!r}, is_error={self.is_error!r})"

    def __eq__(self, other: Any) -> bool:
        if isinstance(other, ToolResult):
            return self.content == other.content and self.is_error == other.is_error
        return False


def _is_mcp_content_list(value: list[Any]) -> bool:
    return all(isinstance(item, dict) and isinstance(item.get("type"), str) and bool(item["type"])
               for item in value)


def _is_mcp_resource_list(value: list[Any]) -> bool:
    return all(isinstance(item, dict) and isinstance(item.get("uri"), str)
               and ("text" in item or "blob" in item) for item in value)


def _is_tool_result_dict(value: Any) -> bool:
    if not isinstance(value, dict) or "content" not in value:
        return False
    keys = set(value)
    if not (keys <= {"content", "isError", "is_error"}):
        return False
    err_keys = keys & {"isError", "is_error"}
    return bool(err_keys) and all(isinstance(value[k], bool) for k in err_keys)


def _format_content(value: Any) -> list[Any]:
    if isinstance(value, list) and _is_mcp_content_list(value):
        return value
    if isinstance(value, str):
        return [{"type": "text", "text": value}]
    return [{"type": "text", "text": json.dumps(value, default=str, allow_nan=False)}]


def content_blocks(value: Any) -> list[Any]:
    """A handler's tool result as MCP content blocks: a list of MCP content
    block dicts is kept, a string becomes one text block, anything else one
    text block of its JSON. If given a ToolResult or a dict with only
    `content` and boolean `isError`/`is_error`, extracts the inner content."""
    if isinstance(value, ToolResult):
        return _format_content(value.content)
    if _is_tool_result_dict(value):
        return _format_content(value["content"])
    return _format_content(value)


def parse_tool_result(value: Any) -> tuple[list[Any], bool]:
    """Parse a handler's tool return value into (content_blocks, is_error).

    Accepts:
    - ToolResult instance
    - dict with "content" and boolean "isError" or "is_error" (no extra keys)
    - list of MCP content blocks
    - string
    - any JSON-serializable value
    """
    if isinstance(value, ToolResult):
        return _format_content(value.content), value.is_error
    if _is_tool_result_dict(value):
        is_error = value["isError"] if "isError" in value else value["is_error"]
        return _format_content(value["content"]), is_error
    return _format_content(value), False


def resource_contents(value: Any, uri: str, mime_type: str) -> list[Any]:
    """A handler's resource read as MCP contents: a list of MCP resource
    content dicts is kept, a string becomes one text content, anything else
    one text content of its JSON."""
    if isinstance(value, list) and _is_mcp_resource_list(value):
        return value
    if isinstance(value, str):
        return [{"uri": uri, "mimeType": mime_type, "text": value}]
    return [{"uri": uri, "mimeType": "application/json",
             "text": json.dumps(value, default=str, allow_nan=False)}]


# --- backoff ----------------------------------------------------------------------

class Backoff:
    """Exponential backoff with jitter: the wait doubles per failed attempt,
    capped at 30 s after a dropped connection and 5 minutes after `rejected`,
    and resets after a successful registration. The wait is the current step
    less up to half of it at random, so services refused together do not
    retry in step."""

    def __init__(self, rand: Callable[[], float] = random.random) -> None:
        self._rand = rand
        self._step = BASE_DELAY_SECONDS

    def reset(self) -> None:
        self._step = BASE_DELAY_SECONDS

    def next_delay(self, *, rejected: bool) -> float:
        cap = REJECTED_CAP_SECONDS if rejected else RETRY_CAP_SECONDS
        step = min(self._step, cap)
        self._step = min(step * 2, cap)
        return step * (0.5 + self._rand() / 2)

    def superseded_delay(self) -> float:
        """The wait after the gateway closed a registered connection as
        superseded (`SUPERSEDED_CLOSE_CODE`): `RETRY_CAP_SECONDS`, with the
        same jitter. The step is left as is."""
        return RETRY_CAP_SECONDS * (0.5 + self._rand() / 2)
