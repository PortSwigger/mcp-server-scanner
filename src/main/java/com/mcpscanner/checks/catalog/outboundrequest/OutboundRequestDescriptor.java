package com.mcpscanner.checks.catalog.outboundrequest;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.issue.Cwe;

import java.util.List;

final class OutboundRequestDescriptor {

    static final CheckDescriptor DESCRIPTOR = new CheckDescriptor(
            "outbound-request",
            "MCP outbound request",
            "Finds MCP fields, headers and OAuth registration URLs that make the server contact a host of "
                    + "the attacker's choosing. That can reach internal services or leak data through the server. "
                    + "Needs Burp Collaborator.",
            "Tests whether the server can be made to contact a host of the attacker's choosing.",
            CheckKind.INSERTION_POINT,
            AuditIssueSeverity.MEDIUM,
            AuditIssueConfidence.FIRM,
            true,
            List.of(
                    "https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices",
                    "https://portswigger.net/burp/application-security-testing/oast",
                    "https://portswigger.net/burp/documentation/collaborator",
                    "https://www.rfc-editor.org/rfc/rfc7591#section-5"),
            "Some MCP tools request caller-supplied URLs by design, such as fetch, browse or scrape tools. A field "
                    + "or header with any other purpose that chooses the host the server connects to lets a caller "
                    + "direct the server's requests, and if credentials are attached they go to that host. Whether "
                    + "internal services or cloud metadata endpoints are reachable depends on the server's egress, "
                    + "which this check does not test. The scanner detects the outbound connection out of band "
                    + "through Burp Collaborator.",
            List.of(new Cwe(441, "Unintended Proxy or Intermediary ('Confused Deputy')")));

    private OutboundRequestDescriptor() {
    }
}
