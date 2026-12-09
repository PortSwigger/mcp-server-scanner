package com.mcpscanner.checks.catalog.oauthredirectpolicy;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.issue.Cwe;

import java.net.URI;
import java.util.List;

final class OAuthRedirectPolicyDescriptor {

    static final CheckDescriptor DESCRIPTOR = new CheckDescriptor(
            "oauth-redirect-policy",
            "MCP OAuth redirect policy",
            "Finds authorization servers that send codes to redirect URIs the client never registered, or "
                    + "accept dangerous redirect URIs at registration, letting an attacker steal authorization "
                    + "codes. It registers and deletes its own probe OAuth clients and never redeems a code.",
            "Tests whether the authorization server sends codes to redirect URIs the client never registered.",
            CheckKind.HOST,
            AuditIssueSeverity.MEDIUM,
            AuditIssueConfidence.FIRM,
            true,
            List.of(
                    "https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization",
                    "https://datatracker.ietf.org/doc/html/rfc9700#section-2.1",
                    "https://datatracker.ietf.org/doc/html/rfc7591#section-2"),
            "An OAuth authorization server must send authorization responses only to a redirect URI registered "
                    + "for the requesting client, compared by exact string match. When it does not, an attacker "
                    + "can steer a victim's authorization code or error to a URI the client never registered.",
            List.of(new Cwe(601, "URL Redirection to Untrusted Site ('Open Redirect')"),
                    new Cwe(20, "Improper Input Validation")));

    private OAuthRedirectPolicyDescriptor() {
    }
}
