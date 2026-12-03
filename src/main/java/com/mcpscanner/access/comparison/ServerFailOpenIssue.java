package com.mcpscanner.access.comparison;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.issue.IssueBodyBuilder;
import com.mcpscanner.checks.issue.IssueMetadataRenderer;

import java.util.Comparator;
import java.util.List;

final class ServerFailOpenIssue {

    static final int EVIDENCE_ITEMS = 3;
    private static final List<AuditIssueSeverity> MOST_SEVERE_FIRST = List.of(AuditIssueSeverity.HIGH,
            AuditIssueSeverity.MEDIUM, AuditIssueSeverity.LOW, AuditIssueSeverity.INFORMATION);

    private final FailOpenCaller caller;
    private final List<FailedItem> failed;
    private final int compared;

    ServerFailOpenIssue(FailOpenCaller caller, List<FailedItem> failed, int compared) {
        this.caller = caller;
        this.failed = List.copyOf(failed);
        this.compared = compared;
    }

    AuditIssue render() {
        List<FailedItem> representative = representative();
        FindingKind kind = representative.get(0).finding().kind();
        AuditIssueSeverity severity = representative.get(0).severity();
        return AuditIssue.auditIssue(caller.serverIssueName(), detail(), kind.remediation(),
                failed.get(0).seed().request().url(), severity, AuditIssueConfidence.FIRM,
                IssueMetadataRenderer.background(caller.serverBackground(), kind.cwes(), kind.references()), "",
                severity, evidence(representative));
    }

    private List<FailedItem> representative() {
        return failed.stream().sorted(Comparator.comparingInt(item -> MOST_SEVERE_FIRST.indexOf(item.severity())))
                .limit(EVIDENCE_ITEMS).toList();
    }

    private String detail() {
        return new IssueBodyBuilder()
                .paragraph(caller.callerName() + " got the owner's exact result on MCP operations on this server.")
                .paragraph("It did so on " + failed.size() + " of " + compared
                        + " MCP operations where its reply could be judged.")
                .section("Affected operations", "")
                .findings(failed.stream().map(item -> item.seed().label()).toList())
                .paragraph("Evidence: the exchanges of up to " + EVIDENCE_ITEMS + " affected operations, "
                        + "highest severity first.")
                .build();
    }

    private static HttpRequestResponse[] evidence(List<FailedItem> representative) {
        return representative.stream().flatMap(item -> item.finding().evidence().stream())
                .toArray(HttpRequestResponse[]::new);
    }
}
