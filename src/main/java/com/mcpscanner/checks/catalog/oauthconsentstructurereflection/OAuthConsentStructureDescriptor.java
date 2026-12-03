package com.mcpscanner.checks.catalog.oauthconsentstructurereflection;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.issue.Cwe;

import java.util.List;

final class OAuthConsentStructureDescriptor {

    static final CheckDescriptor DESCRIPTOR = new CheckDescriptor(
            "oauth-consent-structure-reflection",
            "MCP OAuth consent page HTML structure reflection",
            "Finds OAuth consent pages that render a client's name or state as HTML, which an attacker "
                    + "who registers a client could use to rewrite the page users approve. It registers an OAuth "
                    + "client with a harmless marker and reports the page's script restrictions; it does not claim "
                    + "script execution.",
            "Tests whether a client's name or state is injected as HTML into the OAuth consent page.",
            CheckKind.HOST,
            AuditIssueSeverity.INFORMATION,
            AuditIssueConfidence.TENTATIVE,
            true,
            List.of(
                    "https://modelcontextprotocol.io/specification/2025-11-25/basic/authorization",
                    "https://datatracker.ietf.org/doc/html/rfc7591#section-2",
                    "https://datatracker.ietf.org/doc/html/rfc6749#section-4.1.1",
                    "https://www.w3.org/TR/CSP3/"),
            "OAuth authorization servers that support dynamic client registration let anyone choose a client's "
                    + "display metadata, and the authorization request's state is chosen by whoever builds the "
                    + "link. A consent or authorization page that writes either value without encoding lets an "
                    + "attacker change the page's markup. Whether that leads to script execution depends on the "
                    + "exact context, browser parsing and the page's Content-Security-Policy.",
            List.of(new Cwe(116, "Improper Encoding or Escaping of Output")));

    private OAuthConsentStructureDescriptor() {
    }
}
