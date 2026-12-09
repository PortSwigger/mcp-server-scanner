package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessCell;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.checks.api.AccessOutcome;
import com.mcpscanner.checks.api.Principal;

record AccessCellView(CellSymbol symbol, CellTone tone, String words) {

    static final String NOT_CHECKED = "Not checked";

    static AccessCellView of(AccessRow row, AccessColumn column) {
        if (column instanceof AccessColumn.Identity identity) {
            return identity(row, identity.principal());
        }
        if (column instanceof AccessColumn.Synthetic synthetic) {
            return synthetic(row, synthetic.principalId());
        }
        return new AccessCellView(CellSymbol.DASH, CellTone.NONE, "");
    }

    static String outcome(AccessOutcome outcome, AccessCell cell, Principal owner) {
        return switch (outcome) {
            case SAME_RESULT -> "Same result as " + owner.name();
            case SIMILAR_RESULT -> "Nearly the same result as " + owner.name();
            case DIFFERENT_RESULT -> "Succeeded, different result";
            case REFUSED -> "Refused";
            case SKIPPED_WRITE -> "Not replayed: it may write";
            case NOT_RUN -> "Not compared" + cell.notComparedReason().map(reason -> ": " + reason).orElse("");
            case ERROR -> "No answer";
        };
    }

    private static AccessCellView identity(AccessRow row, Principal principal) {
        AccessCell cell = row.cell(principal.id());
        if (row.ownedBy(principal)) {
            return new AccessCellView(row.checked() ? CellSymbol.FULL : CellSymbol.DASH, CellTone.NONE,
                    "Baseline" + listing(cell));
        }
        if (cell.sameCredentialsAs().isPresent()) {
            return new AccessCellView(CellSymbol.DASH, CellTone.NONE,
                    "Same login as " + cell.sameCredentialsAs().get().name() + ", not compared");
        }
        return outcome(row, cell, tone(row, cell, row.unconfirmedSameResult(principal)));
    }

    private static AccessCellView synthetic(AccessRow row, String principalId) {
        AccessCell cell = row.synthetic(principalId);
        return outcome(row, cell, tone(row, cell, row.unconfirmedSyntheticSameResult(principalId)));
    }

    private static AccessCellView outcome(AccessRow row, AccessCell cell, CellTone tone) {
        String words = cell.outcome().map(value -> outcome(value, cell, row.owner())).orElse(NOT_CHECKED);
        return new AccessCellView(symbol(cell), tone, words + toneWords(tone) + listing(cell));
    }

    private static CellTone tone(AccessRow row, AccessCell cell, boolean unconfirmed) {
        if (cell.reported()) {
            return CellTone.ISSUE;
        }
        if (row.possibleLeak(cell)) {
            return CellTone.POSSIBLE_LEAK;
        }
        return unconfirmed ? CellTone.ALLOWED : CellTone.NONE;
    }

    private static CellSymbol symbol(AccessCell cell) {
        return cell.outcome().map(outcome -> switch (outcome) {
            case SAME_RESULT, SIMILAR_RESULT -> CellSymbol.FULL;
            case DIFFERENT_RESULT -> CellSymbol.HALF;
            case REFUSED -> CellSymbol.EMPTY;
            case SKIPPED_WRITE, NOT_RUN, ERROR -> CellSymbol.DASH;
        }).orElse(CellSymbol.DASH);
    }

    private static String toneWords(CellTone tone) {
        return switch (tone) {
            case ISSUE -> ", issue reported";
            case POSSIBLE_LEAK -> ", possible leak";
            case ALLOWED -> ", allowed?";
            case NONE -> "";
        };
    }

    private static String listing(AccessCell cell) {
        return switch (cell.listing()) {
            case LISTED -> " · in its own list";
            case HIDDEN -> " · not in its own list";
            case NOT_DISCOVERED -> " · its list was not discovered";
            case NO_LISTING -> "";
        };
    }
}
