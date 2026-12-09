package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.issue.Cwe;

import java.util.List;
import java.util.Optional;

final class OAuthTokenAudienceDescriptor {

    static final CheckDescriptor DESCRIPTOR = new CheckDescriptor(
            "oauth-token-audience",
            "MCP OAuth token audience validation",
            "Finds MCP servers accepting a token issued for something else. First it refreshes your OAuth "
                    + "sign-in for a made-up resource and uses the token only if its audience names that resource. "
                    + "Otherwise it registers a second client and gets it a token not naming this server: by "
                    + "client_credentials, or with 'Test OAuth consent with my sign-in' on, by authorization_code "
                    + "with your Burp sign-in cookies. Replays tools/list with it. Never opens a browser.",
            "Tests whether the server refuses a token its authorization server issued for another client or resource.",
            CheckKind.HOST,
            AuditIssueSeverity.HIGH,
            AuditIssueConfidence.FIRM,
            true,
            List.of("https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization#token-handling",
                    "https://www.rfc-editor.org/rfc/rfc8707",
                    "https://www.rfc-editor.org/rfc/rfc9068#section-4"),
            Optional.empty(),
            "An authorization server usually issues tokens to many applications. A resource server that checks "
                    + "only a token's signature, issuer and expiry accepts every one of them, so any application "
                    + "of the same tenant, or anyone who registers a client, can call the MCP server. The MCP "
                    + "authorization specification requires servers to validate that a token was issued "
                    + "specifically for them: its audience (RFC 8707), or, for issuers whose access tokens carry "
                    + "no audience, the client it was issued to.",
            List.of(new Cwe(1390, "Weak Authentication"), new Cwe(863, "Incorrect Authorization")));

    private OAuthTokenAudienceDescriptor() {
    }
}
