package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessCell;
import com.mcpscanner.access.AccessResult;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.access.ListingState;
import com.mcpscanner.checks.api.AccessItemKey;
import com.mcpscanner.checks.api.AccessOutcome;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.crossidentity.SyntheticLabel;

import java.util.ArrayList;
import java.util.List;

final class AccessDetailText {

    static final String NOT_A_PROBLEM = "Not a problem";
    static final String SHOULD_BE_REFUSED = "Should be refused";

    private AccessDetailText() {
    }

    static String describe(AccessRow row, AccessResult result, AccessColumn column) {
        if (column instanceof AccessColumn.Identity identity) {
            return identity(row, identity);
        }
        return column instanceof AccessColumn.Synthetic synthetic ? synthetic(row, synthetic) : item(row, result);
    }

    private static String item(AccessRow row, AccessResult result) {
        List<String> parts = new ArrayList<>();
        parts.add(name(row) + ": " + sentence(result.label()));
        parts.add(row.checked() ? summary(row) : "Check access calls it as " + row.owner().name()
                + ", then as each compared user, " + SyntheticLabel.ALWAYS_COMPARED + ", and compares the results.");
        parts.add("Baseline " + PrincipalLabels.described(row.owner()) + ". " + expectation(row));
        if (row.item().writes()) {
            parts.add("It may write, so it is only replayed after you confirm, as in Scan.");
        }
        return String.join(" ", parts);
    }

    private static String identity(AccessRow row, AccessColumn.Identity column) {
        String result = identityResult(row, column);
        return column.notSignedIn() ? result + " " + notSignedIn(column.principal()) : result;
    }

    static String notSignedIn(Principal principal) {
        return principal.name() + " could not sign in, so these results may not show what " + principal.name()
                + " can reach.";
    }

    private static String identityResult(AccessRow row, AccessColumn.Identity column) {
        Principal principal = column.principal();
        AccessCell cell = row.cell(principal.id());
        String lead = name(row) + " as " + principal.name() + ": ";
        if (row.ownedBy(principal)) {
            return lead + "the baseline. Every other column is compared with " + principal.name() + "'s result. "
                    + listing(row, cell, principal.name());
        }
        if (cell.sameCredentialsAs().isPresent()) {
            return lead + "same login as " + cell.sameCredentialsAs().get().name() + ", so it is not compared. Give "
                    + principal.name() + " another account's credentials on the Users tab.";
        }
        List<String> parts = new ArrayList<>();
        parts.add(lead + cell.outcome().map(outcome -> lowered(AccessCellView.outcome(outcome, cell, row.owner())) + ".")
                .orElse("not checked yet. Check access calls it as " + principal.name() + " and compares the result "
                        + "with " + row.owner().name() + "'s."));
        parts.add(listing(row, cell, principal.name()));
        if (column.withoutIds()) {
            parts.add("No IDs were collected for " + principal.name() + ", so other users' IDs look private to it.");
        }
        parts.addAll(identityVerdict(row, cell, principal));
        return String.join(" ", parts);
    }

    private static List<String> identityVerdict(AccessRow row, AccessCell cell, Principal principal) {
        List<String> parts = new ArrayList<>(AccessFindingText.findings(row, cell));
        if (row.unconfirmedSameResult(principal)) {
            parts.add(unconfirmed(row, principal));
        } else if (cell.findings().isEmpty()) {
            AccessFindingText.markerHint(row, cell).ifPresent(parts::add);
        }
        return parts;
    }

    private static String synthetic(AccessRow row, AccessColumn.Synthetic column) {
        AccessCell cell = row.synthetic(column.principalId());
        List<String> parts = new ArrayList<>();
        parts.add(name(row) + " " + lowered(column.withThe()) + ": " + cell.outcome()
                .map(outcome -> syntheticOutcome(row, cell, outcome))
                .orElse("not checked yet. Check access also calls it " + lowered(column.withThe()) + "."));
        if (cell.listing() != ListingState.NO_LISTING) {
            parts.add(listing(row, cell, column.title()));
        }
        parts.addAll(AccessFindingText.findings(row, cell));
        if (row.unconfirmedSyntheticSameResult(column.principalId())) {
            parts.add("Allowed? Nothing was reported because the call carries none of " + row.owner().name()
                    + "'s IDs. Scan this item with the unauthenticated request execution check to report it, or "
                    + "choose " + NOT_A_PROBLEM + " if anyone may call it.");
        }
        return String.join(" ", parts);
    }

    private static String syntheticOutcome(AccessRow row, AccessCell cell, AccessOutcome outcome) {
        return switch (outcome) {
            case SAME_RESULT -> "same result as " + row.owner().name() + ".";
            case SIMILAR_RESULT -> "nearly the same result as " + row.owner().name()
                    + "'s: most values match, but not all.";
            case REFUSED -> "refused, so this is not an unauthenticated-access issue.";
            default -> lowered(AccessCellView.outcome(outcome, cell, row.owner())) + ".";
        };
    }

    private static String unconfirmed(AccessRow row, Principal principal) {
        if (row.expectation().forbids(principal.role())) {
            return "The expectation does not allow this for " + principal.name() + ", but Check access could not "
                    + "confirm it, so no issue was reported. Run Check access on this item again"
                    + (AccessFindingText.ownerMarked(row) || row.item().writes() ? ""
                            : ", or set " + AccessFindingText.privateMarkerFor(row))
                    + " to confirm it. If it is fine, choose " + NOT_A_PROBLEM + ".";
        }
        return "Allowed? " + principal.name() + " is lower privilege and nothing was reported. If "
                + principal.name() + " should not get it, choose " + SHOULD_BE_REFUSED + "; if it is fine, choose "
                + NOT_A_PROBLEM + ".";
    }

    private static String listing(AccessRow row, AccessCell cell, String lister) {
        String kind = row.item().key().kind() == AccessItemKey.Kind.TOOL ? "tool" : "resource";
        return switch (cell.listing()) {
            case LISTED -> lister + " has this " + kind + " in its own list.";
            case HIDDEN -> lister + " does not have this " + kind + " in its own list.";
            case NOT_DISCOVERED, NO_LISTING -> lister + "'s own " + kind + " list has not been discovered.";
        };
    }

    private static String expectation(AccessRow row) {
        return "Expected: “" + ExpectationText.label(row) + "”"
                + (row.inferred() ? " (inferred from which users list it)." : " (set by you).");
    }

    private static String summary(AccessRow row) {
        long reported = row.anomalies();
        String issues = reported == 0 ? "No issue reported."
                : reported + (reported == 1 ? " cell breaks" : " cells break")
                + " the expectation, reported in Burp's site map.";
        return issues + AccessFindingText.possibleCount(row);
    }

    private static String sentence(String phrase) {
        return phrase.endsWith("?") ? phrase : phrase + ".";
    }

    private static String lowered(String phrase) {
        return Character.toLowerCase(phrase.charAt(0)) + phrase.substring(1);
    }

    private static String name(AccessRow row) {
        return row.item().key().name();
    }
}
