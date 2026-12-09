package com.mcpscanner.checks.catalog.ssrffilterbypass;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.issue.IssueBodyBuilder;
import com.mcpscanner.checks.issue.IssueMetadataRenderer;
import com.mcpscanner.checks.shared.collaborator.InteractionDescription;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

final class SsrfFilterBypassIssues {

    static final String NAME = "MCP server SSRF address filter bypass";
    private static final String REFUSED = "The server refused the loopback URL %s with a reply that did not change "
            + "with the port, which shows an address filter.";
    private static final String BYPASSED = "These spellings of the loopback address, or host names that resolve "
            + "to it, were not refused. A spelling counts when the same spelling of the Burp Collaborator address "
            + "was fetched. A host name counts when its reply differs from the refusal, changes with the port it "
            + "names, and repeats on a second request, which a filter that refuses the name does not produce; "
            + "its Collaborator control only shows that the server fetches host names:";
    private static final String PAGE_SHOWN = "The reply to the loopback probe contains the target's own page, so the "
            + "server fetched the internal address and returned its content.";
    private static final String CONNECTED = "The reply to the loopback probe changed with the port it named and "
            + "repeated on a second request, so the server opened a connection to the loopback address. Confirm the "
            + "impact by requesting an internal service the server can reach.";
    private static final String ATTACHED = "The refusal, the %s loopback probe and its Collaborator control are "
            + "attached.";
    private static final String TENTATIVE = "The scanner cannot see what the server reached at the loopback address, "
            + "only that the filter no longer refused it. Confirm by requesting an internal service the server "
            + "can reach.";
    private static final String REMEDIATION = "Parse the URL with the same parser the HTTP client uses, resolve the "
            + "host, and check every resolved address (including IPv4-mapped IPv6) against private, loopback, "
            + "link-local and unspecified ranges before connecting. Connect to the checked address so a second "
            + "resolution cannot change it, and apply the same check to every redirect.";

    private final CheckDescriptor descriptor;

    SsrfFilterBypassIssues(CheckDescriptor descriptor) {
        this.descriptor = descriptor;
    }

    AuditIssue issue(BypassFinding finding) {
        boolean firm = finding.firm();
        return AuditIssue.auditIssue(NAME, detail(finding), REMEDIATION, finding.base().request().url(),
                descriptor.headlineSeverity(), firm ? AuditIssueConfidence.FIRM : AuditIssueConfidence.TENTATIVE,
                IssueMetadataRenderer.background(descriptor.issueBackground(), descriptor.cwes(),
                        descriptor.references()),
                null, descriptor.headlineSeverity(), exchanges(finding));
    }

    AuditIssue issue(PageBypassFinding finding) {
        String detail = new IssueBodyBuilder()
                .paragraph("Field: " + finding.field().subject())
                .paragraph(String.format(REFUSED, finding.refusal().evidence().url()))
                .paragraph(finding.lead().spelling().label() + ": " + finding.lead().loopback().url()
                        + " was not refused and its reply contains the target's own page.")
                .paragraph(PAGE_SHOWN)
                .build();
        return AuditIssue.auditIssue(NAME, detail, REMEDIATION, finding.base().request().url(),
                descriptor.headlineSeverity(), AuditIssueConfidence.FIRM,
                IssueMetadataRenderer.background(descriptor.issueBackground(), descriptor.cwes(),
                        descriptor.references()), null, descriptor.headlineSeverity(),
                List.of(finding.refusal().evidence().exchange(), finding.lead().loopback().exchange(),
                        finding.page()));
    }

    private static String detail(BypassFinding finding) {
        return new IssueBodyBuilder()
                .paragraph("Field: " + finding.field().subject())
                .paragraph(String.format(REFUSED, finding.refusal().evidence().url()))
                .paragraph(BYPASSED)
                .findings(finding.proven().stream().map(lead -> describe(lead, finding)).toList())
                .paragraph(String.format(ATTACHED, finding.attachedLead().lead().spelling().label()))
                .paragraph(conclusion(finding))
                .build();
    }

    private static String conclusion(BypassFinding finding) {
        if (finding.showsTargetPage()) {
            return PAGE_SHOWN;
        }
        return finding.connectsToLoopback() ? CONNECTED : TENTATIVE;
    }

    private static String describe(ControlledLead lead, BypassFinding finding) {
        String interactions = finding.observed().of(lead.payload()).stream().map(InteractionDescription::of)
                .collect(Collectors.joining("; "));
        return lead.lead().spelling().label() + ": " + lead.lead().loopback().url() + " was not refused; "
                + lead.control().url() + " was fetched (" + interactions + ")";
    }

    private static List<HttpRequestResponse> exchanges(BypassFinding finding) {
        ControlledLead attached = finding.attachedLead();
        return new ArrayList<>(List.of(finding.refusal().evidence().exchange(), attached.lead().loopback().exchange(),
                attached.control().exchange()));
    }
}
