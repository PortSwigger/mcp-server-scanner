package com.mcpscanner.checks.catalog.sessionlifecycle;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.issue.Cwe;

import java.util.List;

final class SessionLifecycleDescriptor {

    static final CheckDescriptor DESCRIPTOR = new CheckDescriptor(
            "session-lifecycle",
            "MCP session lifecycle",
            "Finds guessable MCP session IDs and sessions that still work after they are closed, either "
                    + "of which lets an attacker hijack a session. It opens and closes probe sessions of its own "
                    + "and never closes or disturbs the scanner's live session.",
            "Tests whether MCP session IDs are guessable and whether closed sessions keep working.",
            CheckKind.HOST,
            AuditIssueSeverity.LOW,
            AuditIssueConfidence.FIRM,
            true,
            List.of(
                    "https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#session-management",
                    "https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices#session-hijacking"),
            "An MCP session ID identifies a client's session on a stateful server. If IDs can be predicted, an "
                    + "attacker can address another client's session; if the server treats the ID as a credential, "
                    + "that is enough to act as the other client. A session that survives an explicit DELETE stays "
                    + "usable by anyone who saw its ID after the client believed it was gone.",
            List.of(new Cwe(330, "Use of Insufficiently Random Values"),
                    new Cwe(613, "Insufficient Session Expiration")));

    private SessionLifecycleDescriptor() {
    }
}
