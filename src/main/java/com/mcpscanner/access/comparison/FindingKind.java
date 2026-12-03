package com.mcpscanner.access.comparison;

import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.PrincipalRole;
import com.mcpscanner.checks.api.crossidentity.IdentityIssue;
import com.mcpscanner.checks.api.crossidentity.ResultAvailable;
import com.mcpscanner.checks.issue.Cwe;

import java.util.List;

enum FindingKind {
    OPERATION_AVAILABLE("MCP operation available to a lower-privilege identity",
            "An MCP operation that the configured access expectation reserves for other identities returned the "
                    + "owner's exact result to a lower-privilege or otherwise disallowed identity, while an "
                    + "anonymous request did not get that result.") {
        @Override
        String issueNameFor(PrincipalRole identityRole) {
            return identityRole == PrincipalRole.PEER || identityRole == PrincipalRole.HIGHER
                    ? "MCP operation available to a disallowed identity" : issueName();
        }

        @Override
        AuditIssueSeverity severity(AuditIssueConfidence confidence) {
            return AuditIssueSeverity.HIGH;
        }
    },
    RESULT_AVAILABLE(ResultAvailable.ISSUE_NAME, ResultAvailable.BACKGROUND) {
        @Override
        AuditIssueSeverity severity(AuditIssueConfidence confidence) {
            return ResultAvailable.severity(confidence);
        }

        @Override
        String strength(AuditIssueConfidence confidence) {
            return ResultAvailable.strength(confidence);
        }
    },
    FAKE_TOKEN_ACCEPTED(FailOpenMetadata.FAKE_TOKEN_NAME, FailOpenMetadata.FAKE_TOKEN_BACKGROUND, FailOpenMetadata.REMEDIATION,
            FailOpenMetadata.CWES, FailOpenMetadata.REFERENCES) {
        @Override
        AuditIssueSeverity severity(AuditIssueConfidence confidence) {
            return AuditIssueSeverity.MEDIUM;
        }
    },
    FAKE_TOKEN_REACHES_OWNED_DATA(FailOpenMetadata.FAKE_TOKEN_NAME, FailOpenMetadata.FAKE_TOKEN_BACKGROUND, FailOpenMetadata.REMEDIATION,
            FailOpenMetadata.CWES, FailOpenMetadata.REFERENCES) {
        @Override
        AuditIssueSeverity severity(AuditIssueConfidence confidence) {
            return AuditIssueSeverity.HIGH;
        }
    },
    NO_CREDENTIAL_REACHES_OWNED_DATA(FailOpenMetadata.NO_CREDENTIAL_NAME, FailOpenMetadata.NO_CREDENTIAL_BACKGROUND,
            FailOpenMetadata.REMEDIATION, FailOpenMetadata.CWES,
            FailOpenMetadata.REFERENCES) {
        @Override
        AuditIssueSeverity severity(AuditIssueConfidence confidence) {
            return AuditIssueSeverity.HIGH;
        }
    };

    private final String issueName;
    private final String background;
    private final String remediation;
    private final List<Cwe> cwes;
    private final List<String> references;

    FindingKind(String issueName, String background) {
        this(issueName, background, IdentityIssue.REMEDIATION, AccessIssueMetadata.CWES,
                AccessIssueMetadata.REFERENCES);
    }

    FindingKind(String issueName, String background, String remediation, List<Cwe> cwes, List<String> references) {
        this.issueName = issueName;
        this.background = background;
        this.remediation = remediation;
        this.cwes = cwes;
        this.references = references;
    }

    abstract AuditIssueSeverity severity(AuditIssueConfidence confidence);

    String strength(AuditIssueConfidence confidence) {
        return "";
    }

    String issueName() {
        return issueName;
    }

    String issueNameFor(PrincipalRole identityRole) {
        return issueName;
    }

    String background() {
        return background;
    }

    String remediation() {
        return remediation;
    }

    List<Cwe> cwes() {
        return cwes;
    }

    List<String> references() {
        return references;
    }
}
