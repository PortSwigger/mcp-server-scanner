from __future__ import annotations

import re

from tests.conftest import ServerFactory
from tests.support import McpSession, tool_text

TOOL = "get_deployment_config"
AWS_ACCESS_KEY_ID = re.compile(r"\b((?:A3T[A-Z0-9]|AKIA|ASIA|ABIA|ACCA)[A-Z2-7]{16})\b")
AWS_SECRET_ACCESS_KEY = re.compile(r"(?<![A-Za-z0-9/+])[A-Za-z0-9/+]{40}(?![A-Za-z0-9/+])")
GITHUB_PAT = re.compile(r"ghp_[0-9a-zA-Z]{36}")
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
SECRET_SHAPES = (AWS_ACCESS_KEY_ID, AWS_SECRET_ACCESS_KEY, GITHUB_PAT)


def _session(make_server: ServerFactory, mode: str) -> McpSession:
    return make_server(vulns={"secret_disclosure": mode}, page_size=1000).session()


def _config(session: McpSession) -> str:
    return tool_text(session.call_tool(TOOL, {}))


def test_tool_is_listed_as_read_only(make_server: ServerFactory) -> None:
    tools = {tool["name"]: tool for tool in _session(make_server, "vulnerable").result("tools/list")["tools"]}
    assert tools[TOOL]["annotations"] == {"readOnlyHint": True, "destructiveHint": False}


def test_vulnerable_output_carries_secrets_a_scanner_flags(make_server: ServerFactory) -> None:
    config = _config(_session(make_server, "vulnerable"))
    access_key_id = AWS_ACCESS_KEY_ID.search(config)
    assert access_key_id is not None
    assert not access_key_id.group(1).endswith("EXAMPLE")
    for shape in (AWS_SECRET_ACCESS_KEY, GITHUB_PAT, EMAIL):
        assert shape.search(config), shape.pattern


def test_vulnerable_output_is_stable_across_calls(make_server: ServerFactory) -> None:
    session = _session(make_server, "vulnerable")
    assert _config(session) == _config(session)


def test_safe_output_redacts_the_secrets(make_server: ServerFactory) -> None:
    config = _config(_session(make_server, "safe"))
    assert "region" in config
    for shape in SECRET_SHAPES:
        assert not shape.search(config), shape.pattern
