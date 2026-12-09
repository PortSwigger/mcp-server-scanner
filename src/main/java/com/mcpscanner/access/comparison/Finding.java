package com.mcpscanner.access.comparison;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import com.mcpscanner.checks.api.AccessFinding;
import com.mcpscanner.checks.api.Principal;

import java.util.List;
import java.util.Objects;
import java.util.Set;

record Finding(FindingKind kind, String family, AuditIssueConfidence confidence, String observation,
               Principal principal, List<HttpRequestResponse> evidence, Set<Confirmation> confirmations) {

    Finding {
        evidence = evidence.stream().filter(Objects::nonNull).toList();
        confirmations = Set.copyOf(confirmations);
    }

    Finding(FindingKind kind, String family, AuditIssueConfidence confidence, String observation,
            Principal principal, List<HttpRequestResponse> evidence) {
        this(kind, family, confidence, observation, principal, evidence, Set.of());
    }

    static Finding confirmedBy(Set<Confirmation> confirmations, FindingKind kind, String family, String observation,
                               Principal principal, List<HttpRequestResponse> evidence) {
        return new Finding(kind, family, confirmations.isEmpty() ? AuditIssueConfidence.TENTATIVE
                : AuditIssueConfidence.FIRM, observation, principal, evidence, confirmations);
    }

    boolean filed() {
        return kind == FindingKind.OPERATION_AVAILABLE || firm();
    }

    AccessFinding accessFinding(Principal owner) {
        return accessFinding(owner, false);
    }

    AccessFinding accessFinding(Principal owner, boolean writeItem) {
        return new AccessFinding(accessKind(), FindingSummary.of(this, owner, writeItem));
    }

    boolean firm() {
        return confidence != AuditIssueConfidence.TENTATIVE;
    }

    private AccessFinding.Kind accessKind() {
        if (!filed()) {
            return AccessFinding.Kind.POSSIBLE_OBJECT_LEVEL;
        }
        return switch (kind) {
            case OPERATION_AVAILABLE, FAKE_TOKEN_ACCEPTED, FAKE_TOKEN_REACHES_OWNED_DATA ->
                    AccessFinding.Kind.OPERATION_LEVEL;
            case RESULT_AVAILABLE, NO_CREDENTIAL_REACHES_OWNED_DATA -> AccessFinding.Kind.OBJECT_LEVEL;
        };
    }
}
