package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.issue.IssueBodyBuilder;
import com.mcpscanner.checks.issue.IssueMetadataRenderer;

import java.util.ArrayList;
import java.util.List;

final class OAuthTokenAudienceIssues {

    static final String NAME = "MCP server accepts an access token not issued for it";
    private static final String REMEDIATION = "Validate that every access token was issued for this server: "
            + "require its audience (aud) to name this server's resource identifier, and for issuers whose "
            + "access tokens carry no audience, require the client_id or azp claim to name this server's own "
            + "client. Ask clients to request tokens with the resource parameter (RFC 8707).";

    private final CheckDescriptor descriptor;

    OAuthTokenAudienceIssues(CheckDescriptor descriptor) {
        this.descriptor = descriptor;
    }

    AuditIssue issue(AudienceFinding finding) {
        return AuditIssue.auditIssue(NAME, detail(finding), REMEDIATION, finding.base().request().url(),
                descriptor.headlineSeverity(), descriptor.headlineConfidence(),
                IssueMetadataRenderer.background(descriptor.issueBackground(), descriptor.cwes(),
                        descriptor.references()),
                null, descriptor.headlineSeverity(), exchanges(finding));
    }

    private static String detail(AudienceFinding finding) {
        String audience = finding.foreign().audiences().map(List::toString).orElse("[]");
        return new IssueBodyBuilder()
                .paragraph("The server refused a tools/list call without a token and with a malformed token, and "
                        + "accepted it with the held token" + finding.heldClientId().map(id -> " (client "
                        + id + ")").orElse("") + ".")
                .paragraph(finding.foreign().provenance().obtained() + " Token audience: " + audience
                        + ". The server accepted that token on two calls, and refused it once it was altered, so it "
                        + "verifies the token but not whom it was issued for.")
                .paragraph(attachments(finding) + " " + finding.afterwards())
                .build();
    }

    private static String attachments(AudienceFinding finding) {
        String introspection = finding.foreign().audienceEvidence().isEmpty() ? ""
                : ", the authorization server's introspection of the token";
        return "Attached: the refusal without a token, the refusal of the altered token, the token response"
                + introspection + " and the accepted call.";
    }

    private static List<HttpRequestResponse> exchanges(AudienceFinding finding) {
        List<HttpRequestResponse> exchanges = new ArrayList<>(List.of(finding.baseline().anonymous(),
                finding.accepted().tampered(), finding.foreign().granted().exchange()));
        exchanges.addAll(finding.foreign().audienceEvidence());
        exchanges.add(finding.accepted().accepted());
        return exchanges;
    }
}
