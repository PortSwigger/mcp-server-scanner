package com.mcpscanner.checks.catalog.originhostadmission;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.issue.Cwe;

import java.util.List;

final class OriginHostAdmissionDescriptor {

    static final CheckDescriptor DESCRIPTOR = new CheckDescriptor(
            "origin-host-admission",
            "MCP Origin/Host admission",
            "Finds servers that accept requests with hostile Origin or Host headers, the precondition for "
                    + "DNS rebinding and cross-site attacks on local MCP servers. It also reports CORS policies "
                    + "that let a foreign site read MCP replies. Only read-only requests are replayed.",
            "Tests whether the server accepts hostile Origin and Host headers, enabling DNS rebinding and cross-site requests.",
            CheckKind.HOST,
            AuditIssueSeverity.HIGH,
            AuditIssueConfidence.FIRM,
            true,
            List.of(
                    "https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#security-warning",
                    "https://portswigger.net/web-security/cors"),
            "The MCP transport specification requires servers to validate the Origin header and recommends "
                    + "binding local servers to loopback. Accepting a foreign Origin or Host is a precondition for "
                    + "a web page in the user's browser to drive a local server through cross-site requests or DNS "
                    + "rebinding; whether a browser can actually deliver the request depends on CORS, TLS and how "
                    + "the server is reached.",
            List.of(new Cwe(346, "Origin Validation Error")));

    private OriginHostAdmissionDescriptor() {
    }
}
