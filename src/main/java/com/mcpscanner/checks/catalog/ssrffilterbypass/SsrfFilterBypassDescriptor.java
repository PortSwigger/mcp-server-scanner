package com.mcpscanner.checks.catalog.ssrffilterbypass;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.issue.Cwe;

import java.util.List;

final class SsrfFilterBypassDescriptor {

    static final CheckDescriptor DESCRIPTOR = new CheckDescriptor(
            "ssrf-filter-bypass",
            "MCP SSRF address filter bypass",
            "Tests URL-valued tool arguments for a loopback address filter that another spelling of the address, "
                    + "or a host name that resolves to it, bypasses. Runs HTTP and HTTPS independently. Burp "
                    + "Collaborator, a returned copy of the target's own page, or a reply that shows a connection "
                    + "supplies proof.",
            "Tests whether other spellings of a loopback address, or loopback host names, get past an MCP tool's "
                    + "address filter.",
            CheckKind.INSERTION_POINT,
            AuditIssueSeverity.HIGH,
            AuditIssueConfidence.FIRM,
            true,
            List.of(
                    "https://portswigger.net/web-security/ssrf#circumventing-common-ssrf-defenses",
                    "https://modelcontextprotocol.io/specification/2025-11-25/basic/security_best_practices",
                    "https://url.spec.whatwg.org/#concept-ipv4-parser"),
            "MCP tools that fetch a caller's URL often refuse private, loopback and link-local destinations so "
                    + "callers cannot reach internal services or cloud metadata. Such filters commonly compare the "
                    + "host as written against a list of private ranges, while the HTTP client parses the same "
                    + "host into an address with different rules. An address the filter does not recognise, such "
                    + "as ::ffff:7f00:1 or 2130706433, still connects to loopback, and so does a host name such as "
                    + "ip6-localhost that the filter never resolves, so the filter only appears to protect internal "
                    + "destinations.",
            List.of(new Cwe(918, "Server-Side Request Forgery (SSRF)")));

    private SsrfFilterBypassDescriptor() {
    }
}
