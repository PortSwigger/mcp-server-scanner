package com.mcpscanner.access.comparison;

import com.mcpscanner.checks.api.Principal;

import java.util.stream.Collectors;

final class FindingSummary {

    private final boolean writeItem;

    private FindingSummary(boolean writeItem) {
        this.writeItem = writeItem;
    }

    static String of(Finding finding, Principal owner, boolean writeItem) {
        return new FindingSummary(writeItem).summary(finding, owner);
    }

    private String summary(Finding finding, Principal owner) {
        String identity = finding.principal().name();
        String ownerName = owner.name();
        return switch (finding.kind()) {
            case OPERATION_AVAILABLE -> "Operation-level: " + identity + " reached an operation the expectation "
                    + "does not allow it, with " + ownerName + "'s result" + strength(finding, owner);
            case RESULT_AVAILABLE -> resultSummary(finding, owner, identity, ownerName);
            case FAKE_TOKEN_ACCEPTED, FAKE_TOKEN_REACHES_OWNED_DATA -> "Operation-level: " + identity + " got "
                    + ownerName + "'s result; " + Principal.ANONYMOUS_NAME + " did not";
            case NO_CREDENTIAL_REACHES_OWNED_DATA -> "Object-level: " + identity + " got " + ownerName
                    + "'s result for " + ownerName + "'s object";
        };
    }

    private String resultSummary(Finding finding, Principal owner, String identity, String ownerName) {
        if (finding.family().equals(IdentityFindings.MARKER_REPLAY)) {
            return "Object-level: " + identity + " received " + ownerName + "'s private marker";
        }
        if (finding.family().equals(IdentityFindings.SIMILAR_REPLAY)) {
            return "Object-level: " + identity + " received a result nearly the same as " + ownerName + "'s"
                    + strength(finding, owner);
        }
        if (finding.family().equals(ForeignReferenceProbe.FAMILY)) {
            return "Object-level: " + ownerName + "'s credentials reached " + identity + "'s object"
                    + strength(finding, finding.principal());
        }
        return "Object-level: " + identity + " received " + ownerName + "'s result for the same arguments"
                + strength(finding, owner);
    }

    private String strength(Finding finding, Principal markerHolder) {
        if (finding.firm()) {
            return " (Firm — " + finding.confirmations().stream().sorted()
                    .map(confirmation -> confirmed(confirmation, finding, markerHolder))
                    .collect(Collectors.joining("; ")) + ")";
        }
        if (writeItem) {
            return " (Tentative — a write's reply cannot carry " + markerHolder.name() + "'s private marker)";
        }
        return markerHolder.privateMarker().filter(marker -> !marker.isBlank()).isPresent()
                ? " (Tentative — " + markerHolder.name() + "'s private marker did not appear)"
                : " (Tentative — no private marker configured for " + markerHolder.name() + ")";
    }

    private static String confirmed(Confirmation confirmation, Finding finding, Principal markerHolder) {
        return switch (confirmation) {
            case PRIVATE_MARKER -> markerHolder.name() + "'s private marker appeared";
            case ABSENT_FROM_OWN_LIST -> "not in " + finding.principal().name() + "'s own list";
        };
    }
}
