package com.mcpscanner.checks.catalog.sessionbinding;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.issue.Cwe;

import java.util.List;

final class SessionBindingDescriptor {

    static final String ID = "session-binding";

    private static final List<String> REFERENCES = List.of(
            "https://modelcontextprotocol.io/specification/2025-06-18/basic/security_best_practices",
            "https://cwe.mitre.org/data/definitions/384.html",
            "https://cwe.mitre.org/data/definitions/639.html");

    static final CheckDescriptor DESCRIPTOR = new CheckDescriptor(
            ID,
            "MCP session binding across identities",
            "Finds stateful MCP servers that let another user's credentials use or take over someone "
                    + "else's session, exposing their results. Needs at least one compared user.",
            "Tests whether another user's credentials can use or take over an existing MCP session.",
            CheckKind.REQUEST,
            AuditIssueSeverity.HIGH,
            AuditIssueConfidence.FIRM,
            true,
            REFERENCES,
            "An MCP session is opened by one authenticated principal. A server that does not bind the session to "
                    + "that principal lets another user who presents the session ID with their own credential run "
                    + "operations in the first user's context, or take the session over.",
            List.of(new Cwe(384, "Session Fixation"),
                    new Cwe(639, "Authorization Bypass Through User-Controlled Key")));

    private SessionBindingDescriptor() {
    }
}
