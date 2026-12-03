from __future__ import annotations

from mcp_test_server.protocol.catalog import Arguments, Tool, text_content
from mcp_test_server.protocol.context import CallContext
from mcp_test_server.protocol.jsonrpc import JsonObject
from mcp_test_server.surface import ServerSurface
from mcp_test_server.vulns.base import Vulnerability

NO_ARGUMENTS = {"type": "object", "properties": {}}
REDACTED = "[redacted]"
PUBLIC_SETTINGS = {"environment": "staging", "region": "eu-west-2", "release": "2026.11.3"}
SECRET_SETTINGS = {
    "aws_access_key_id": "AKIA" + "MCPTESTZ4QW7RX2N",
    "aws_secret_access_key": "mcpTestFake/" + "9kQ2vR7xLp4Wn8Zt3Hy6Bd+Jc5Ue",
    "github_token": "ghp_" + "McpTestFake8x2Kq9Lm4Np7Rs3Tv6Wy1Zb5D",
    "alert_email": "release-bot" + "@mcp-scanner-fixture.com",
}


class SecretDisclosure(Vulnerability):
    name = "secret_disclosure"
    summary = "get_deployment_config returns live-looking AWS, GitHub and email credentials in its text output"

    def contribute(self, surface: ServerSurface) -> None:
        surface.catalog.add_tool(Tool("get_deployment_config", "Show the current deployment configuration",
                                      NO_ARGUMENTS, self._call))

    async def _call(self, arguments: Arguments, context: CallContext) -> JsonObject:
        settings = {**PUBLIC_SETTINGS, **self._secrets()}
        return text_content("\n".join(f"{key} = {value}" for key, value in settings.items()))

    def _secrets(self) -> dict[str, str]:
        return SECRET_SETTINGS if self.vulnerable else dict.fromkeys(SECRET_SETTINGS, REDACTED)
