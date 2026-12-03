package com.mcpscanner.checks.catalog.unadvertisedcapability;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.issue.IssueBodyBuilder;
import com.mcpscanner.checks.issue.IssueMetadataRenderer;
import com.mcpscanner.mcp.capability.AnswerShape;
import com.mcpscanner.mcp.capability.UnknownMethodControl;

import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

final class UnadvertisedCapabilityIssues {

    static final String ISSUE_NAME = "MCP capability answered but not advertised";

    private static final String EVIDENCE_SCOPE = "The scanner opened an MCP session of its own with the configured "
            + "credentials, read the capabilities its initialize reply declares, and sent each method of an "
            + "undeclared capability once as a well-formed request. Capabilities the server declares were not "
            + "probed. Completion and subscription were sent only to a prompt or resource selected in the scan, "
            + "logging/setLevel asked for debug, the most verbose level, any subscription made was removed with "
            + "resources/unsubscribe, and the session was closed. "
            + "No tool was called, no resource read and no prompt fetched.";
    private static final String CONTROL_REFUSED = "A request for a method that does not exist, sent in the same "
            + "session, was answered with an error, so the server does not answer every method it receives.";
    private static final String CONTROL_UNANSWERED = "A request for a method that does not exist, sent in the same "
            + "session, got no JSON-RPC answer, so only answers whose result has the method's own shape are "
            + "reported; an empty result proves nothing without that control.";
    private static final String CONTROL_ANSWERED = "A request for a method that does not exist, sent in the same "
            + "session, was also answered with a result, so only answers whose result has the method's own shape "
            + "and differs from that result are reported; an empty result proves nothing on this server.";
    private static final String REMEDIATION = "Declare every capability the server is meant to offer in the "
            + "capabilities object of its initialize reply, so clients, gateways and security reviews account for "
            + "it. If a feature is not meant to be offered, unregister its request handlers so its methods are "
            + "answered with JSON-RPC error -32601 (Method not found).";

    private final CheckDescriptor descriptor;

    UnadvertisedCapabilityIssues(CheckDescriptor descriptor) {
        this.descriptor = descriptor;
    }

    Optional<AuditIssue> issueFor(ProbeFindings findings, InitializeReply initialize, String baseUrl) {
        if (findings.admitted().isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(AuditIssue.auditIssue(ISSUE_NAME, detail(findings), REMEDIATION, baseUrl,
                descriptor.headlineSeverity(), descriptor.headlineConfidence(),
                IssueMetadataRenderer.background(descriptor.issueBackground(), descriptor.cwes(),
                        descriptor.references()),
                null, descriptor.headlineSeverity(), evidence(findings, initialize)));
    }

    private static String detail(ProbeFindings findings) {
        return new IssueBodyBuilder()
                .paragraph("The server's initialize reply does not declare these capabilities, yet the server "
                        + "answered their methods with a valid result:")
                .findings(findings.admitted().stream().map(UnadvertisedCapabilityIssues::finding).toList())
                .paragraph(controlParagraph(findings.controlOutcome()))
                .paragraph(EVIDENCE_SCOPE)
                .build();
    }

    private static String controlParagraph(UnknownMethodControl.Outcome outcome) {
        return switch (outcome) {
            case REFUSED -> CONTROL_REFUSED;
            case ANSWERED -> CONTROL_ANSWERED;
            case UNANSWERED -> CONTROL_UNANSWERED;
        };
    }

    private static String finding(ProbeReply reply) {
        return reply.method().capability().label() + ": " + reply.method().method() + " returned "
                + described(reply.method().shape());
    }

    private static String described(AnswerShape shape) {
        return shape instanceof AnswerShape.ArrayAt array
                ? "a result with a " + String.join(".", array.path()) + " array"
                : "a result instead of an error";
    }

    private static List<HttpRequestResponse> evidence(ProbeFindings findings, InitializeReply initialize) {
        return Stream.of(Stream.of(initialize.exchange()), findings.admitted().stream().map(ProbeReply::exchange),
                        findings.control().stream())
                .flatMap(exchanges -> exchanges)
                .toList();
    }
}
