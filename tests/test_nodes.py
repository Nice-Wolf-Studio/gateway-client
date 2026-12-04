"""Multi-node services: an optional `node` (and `node_priority`) in the
`register` frame, validated locally with the gateway's rules, taken from
arguments or SERVICE_NODE / SERVICE_NODE_PRIORITY, and sent unchanged on
every re-registration. Plus a tool's optional `_meta` `wolf/route_arg`."""

from __future__ import annotations

import asyncio
import dataclasses

import pytest
from helpers import TOOLS, fake_gateway, make_config, make_service, recv_json, run, send_json

from gateway_client import Config, ConfigError, KeyPair
from gateway_client.protocol import (
    ROUTE_ARG_META,
    Declaration,
    check_node,
    check_node_priority,
)

BASE = {"SERVICE_NAME": "svc", "SERVICE_CREDENTIAL": "cred",
        "GATEWAY_BACKEND_URL": "wss://gw.example/backend"}


def _env(**extra):
    return {**BASE, "SERVICE_PRIVATE_KEY": KeyPair.generate().private_b64(), **extra}


# --- register frame ------------------------------------------------------------------

def test_register_frame_without_node_is_unchanged():
    frame = Declaration.build(TOOLS).register("svc", "c", "k")
    assert "node" not in frame and "node_priority" not in frame
    assert set(frame) == {"type", "contract_version", "service", "credential",
                          "public_key", "accepts_caller", "tools", "resources"}


def test_register_frame_with_node_and_priority():
    frame = Declaration.build(TOOLS).register("svc", "c", "k", node="mac", node_priority=10)
    assert frame["node"] == "mac" and frame["node_priority"] == 10


def test_register_frame_with_node_only_leaves_priority_to_the_gateway():
    frame = Declaration.build(TOOLS).register("svc", "c", "k", node="pc")
    assert frame["node"] == "pc" and "node_priority" not in frame


def test_register_frame_refuses_priority_without_node():
    with pytest.raises(ValueError, match="needs a node"):
        Declaration.build(TOOLS).register("svc", "c", "k", node_priority=5)


@pytest.mark.parametrize("good", ["a", "0", "mac", "pc-2", "a" * 32, "9-node"])
def test_good_node_names(good):
    assert check_node(good) == good


@pytest.mark.parametrize("bad", ["", "-mac", "Mac", "mac_1", "a" * 33, "mac ", " mac",
                                 "mac\n", "mäc", "mac.local", 1, None, b"mac"])
def test_bad_node_names(bad):
    with pytest.raises(ValueError, match="node must match"):
        check_node(bad)


@pytest.mark.parametrize("good", [0, 1, 100, 1000])
def test_good_priorities(good):
    assert check_node_priority(good) == good


@pytest.mark.parametrize("bad", [-1, 1001, 1.5, "10", True, None])
def test_bad_priorities(bad):
    with pytest.raises(ValueError, match="node_priority"):
        check_node_priority(bad)


def test_register_frame_refuses_a_bad_node():
    with pytest.raises(ValueError):
        Declaration.build(TOOLS).register("svc", "c", "k", node="Bad_Node")
    with pytest.raises(ValueError):
        Declaration.build(TOOLS).register("svc", "c", "k", node="mac", node_priority=5000)


# --- configuration -------------------------------------------------------------------

def test_config_without_node():
    cfg = Config.load(env=_env())
    assert cfg.node is None and cfg.node_priority is None


def test_config_node_from_env():
    cfg = Config.load(env=_env(SERVICE_NODE="pc", SERVICE_NODE_PRIORITY="200"))
    assert (cfg.node, cfg.node_priority) == ("pc", 200)


def test_config_blank_env_is_unset():
    cfg = Config.load(env=_env(SERVICE_NODE="  ", SERVICE_NODE_PRIORITY=""))
    assert cfg.node is None and cfg.node_priority is None


def test_config_arguments_win_over_env():
    cfg = Config.load(env=_env(SERVICE_NODE="pc", SERVICE_NODE_PRIORITY="200"),
                      node="mac", node_priority=10)
    assert (cfg.node, cfg.node_priority) == ("mac", 10)


@pytest.mark.parametrize("env", [
    {"SERVICE_NODE": "Mac"},
    {"SERVICE_NODE": "-pc"},
    {"SERVICE_NODE": "a" * 33},
    {"SERVICE_NODE": "pc", "SERVICE_NODE_PRIORITY": "1001"},
    {"SERVICE_NODE": "pc", "SERVICE_NODE_PRIORITY": "-1"},
    {"SERVICE_NODE": "pc", "SERVICE_NODE_PRIORITY": "high"},
    {"SERVICE_NODE": "pc", "SERVICE_NODE_PRIORITY": "1.5"},
    {"SERVICE_NODE_PRIORITY": "10"},
])
def test_config_refuses_bad_node_settings(env):
    with pytest.raises(ConfigError, match="SERVICE_NODE"):
        Config.load(env=_env(**env))


@pytest.mark.parametrize("kwargs", [
    {"node": ""}, {"node": "UPPER"}, {"node": 7},
    {"node": "pc", "node_priority": 1001}, {"node": "pc", "node_priority": True},
    {"node_priority": 5},
])
def test_config_refuses_bad_node_arguments(kwargs):
    with pytest.raises(ConfigError, match="SERVICE_NODE"):
        Config.load(env=_env(), **kwargs)


def test_service_keyword_arguments_reach_the_config():
    from gateway_client import GatewayService

    async def on_call(tool, arguments, caller):
        return "ok"

    svc = GatewayService(tools=TOOLS, on_call=on_call, url="ws://127.0.0.1:1/backend",
                         service_name="svc", credential="c",
                         private_key=KeyPair.generate(), node="mac", node_priority=1)
    assert svc.node == "mac" and svc.config.node_priority == 1


# --- on the wire ---------------------------------------------------------------------

def test_service_registers_and_reregisters_with_the_same_node():
    async def main():
        loop = asyncio.get_running_loop()
        done = loop.create_future()
        registered = loop.create_future()

        async def handler(ws):
            first = await recv_json(ws)
            await send_json(ws, {"type": "registered"})
            registered.set_result(None)
            again = await recv_json(ws)
            await send_json(ws, {"type": "registered"})
            done.set_result((first, again))
            await ws.wait_closed()

        async with fake_gateway(handler) as url:
            service = make_service(url)
            service.config = dataclasses.replace(make_config(url), node="pc",
                                                 node_priority=200)
            runner = asyncio.create_task(service.run())
            await registered
            await service.wait_registered(5)
            await service.update(instructions="New text.")
            result = await asyncio.wait_for(done, 5)
            await service.stop()
            await runner
            return result

    first, again = run(main())
    for frame in (first, again):
        assert frame["type"] == "register"
        assert frame["node"] == "pc" and frame["node_priority"] == 200
    assert again["instructions"] == "New text."


def test_service_without_node_sends_no_node_fields():
    async def main():
        loop = asyncio.get_running_loop()
        done = loop.create_future()

        async def handler(ws):
            done.set_result(await recv_json(ws))
            await send_json(ws, {"type": "registered"})
            await ws.wait_closed()

        async with fake_gateway(handler) as url:
            service = make_service(url)
            runner = asyncio.create_task(service.run())
            frame = await asyncio.wait_for(done, 5)
            await service.stop()
            await runner
            return frame

    frame = run(main())
    assert "node" not in frame and "node_priority" not in frame


# --- _meta wolf/route_arg ------------------------------------------------------------

def _tool(meta):
    return {"name": "job", "description": "d",
            "inputSchema": {"type": "object", "properties": {"job_id": {"type": "string"}}},
            "_meta": meta}


def test_route_arg_meta_is_kept_on_the_wire():
    frame = Declaration.build([_tool({ROUTE_ARG_META: "job_id", "x": 1})]).register(
        "svc", "c", "k")
    assert frame["tools"][0]["_meta"] == {"wolf/route_arg": "job_id", "x": 1}


@pytest.mark.parametrize("meta, match", [
    ("job_id", "_meta must be an object"),
    ({ROUTE_ARG_META: ""}, "non-empty string"),
    ({ROUTE_ARG_META: 3}, "non-empty string"),
    ({ROUTE_ARG_META: "other"}, "not a property"),
])
def test_route_arg_meta_is_checked(meta, match):
    with pytest.raises(ValueError, match=match):
        Declaration.build([_tool(meta)])
