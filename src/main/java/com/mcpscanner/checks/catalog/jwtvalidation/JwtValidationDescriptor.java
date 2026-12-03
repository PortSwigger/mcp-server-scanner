package com.mcpscanner.checks.catalog.jwtvalidation;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.issue.Cwe;

import java.util.List;
import java.util.Optional;

final class JwtValidationDescriptor {

    static final CheckDescriptor DESCRIPTOR = new CheckDescriptor(
            "jwt-validation",
            "MCP JWT access token validation",
            "Finds servers that accept forged or unsigned JWT access tokens, which lets anyone mint a "
                    + "token for any user. When a forgery is accepted, it also checks whether issuer, audience and "
                    + "expiry are enforced. Runs only when the primary user's bearer token is a JWT.",
            "Tests whether the server accepts forged or unsigned JWT access tokens.",
            CheckKind.HOST,
            AuditIssueSeverity.HIGH,
            AuditIssueConfidence.FIRM,
            true,
            List.of(
                    "https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization#token-handling",
                    "https://datatracker.ietf.org/doc/html/rfc8725",
                    "https://datatracker.ietf.org/doc/html/rfc9068",
                    "https://portswigger.net/web-security/jwt"),
            Optional.of("JWT access token validation"),
            "An MCP server that accepts a JWT whose signature it did not verify lets anyone mint an access token "
                    + "with claims of their choosing, such as another user's subject, and reach the operations that "
                    + "token would authorise.",
            List.of(new Cwe(347, "Improper Verification of Cryptographic Signature"),
                    new Cwe(287, "Improper Authentication")));

    private JwtValidationDescriptor() {
    }
}
