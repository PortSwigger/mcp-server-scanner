package com.mcpscanner.checks.catalog.oauthauthorizationconsent;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.issue.Cwe;

import java.util.List;

final class OAuthAuthorizationConsentDescriptor {

    static final CheckDescriptor DESCRIPTOR = new CheckDescriptor(
            "oauth-authorization-consent",
            "MCP OAuth authorization without login or consent",
            "Finds authorization servers that issue codes without a login or consent page, so any "
                    + "registered client can get a user's token silently. It registers throwaway OAuth clients, "
                    + "revokes every token it gets and deletes its clients when the server allows. With the \"Test "
                    + "OAuth consent with my sign-in\" setting on, it also tests with your signed-in session.",
            "Tests whether the authorization server issues working tokens without the user signing in or consenting.",
            CheckKind.HOST,
            AuditIssueSeverity.HIGH,
            AuditIssueConfidence.FIRM,
            true,
            List.of(
                    "https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices",
                    "https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.2",
                    "https://datatracker.ietf.org/doc/html/rfc9700#section-4.2"),
            "An MCP server's authorization endpoint must authenticate the user and obtain their consent before it "
                    + "issues an authorization code, and an authorization code must be redeemable only once. "
                    + "When it issues codes to anyone, any client that can reach it obtains the user's access, and "
                    + "a code redeemed twice yields tokens to whoever replays it.",
            List.of(new Cwe(306, "Missing Authentication for Critical Function"),
                    new Cwe(862, "Missing Authorization"),
                    new Cwe(367, "Time-of-check Time-of-use (TOCTOU) Race Condition")));

    private OAuthAuthorizationConsentDescriptor() {
    }
}
