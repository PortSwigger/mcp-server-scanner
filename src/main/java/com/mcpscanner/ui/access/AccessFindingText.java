package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessCell;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.checks.api.AccessFinding;
import com.mcpscanner.checks.api.AccessOutcome;

import java.util.List;
import java.util.Optional;

final class AccessFindingText {

    private static final String REPORTED = ". Reported in Burp's site map.";

    private AccessFindingText() {
    }

    static Optional<String> markerHint(AccessRow row, AccessCell cell) {
        return sameResult(cell) && !ownerMarked(row) && !row.item().writes()
                ? Optional.of("Set " + privateMarkerFor(row) + " to detect data leaks.") : Optional.empty();
    }

    static List<String> findings(AccessRow row, AccessCell cell) {
        return cell.findings().stream().map(finding -> line(row, finding)).toList();
    }

    static String possibleCount(AccessRow row) {
        long possible = row.possibleFindings();
        if (possible == 0) {
            return "";
        }
        return " " + possible + (possible == 1 ? " possible leak" : " possible leaks")
                + (row.item().writes() ? " that a write's reply cannot confirm." : " to confirm with a private marker.");
    }

    private static String line(AccessRow row, AccessFinding finding) {
        if (finding.reported()) {
            return finding.summary() + REPORTED;
        }
        if (row.expectation() == AccessExpectation.SHARED_BY_DESIGN) {
            return "Marked " + AccessDetailText.NOT_A_PROBLEM + ", so this is expected: " + finding.summary() + ".";
        }
        return "Possible leak, not reported: " + finding.summary() + ". "
                + (row.item().writes() ? unconfirmableWrite(row) : "Set " + privateMarkerFor(row) + " to confirm it.");
    }

    private static String unconfirmableWrite(AccessRow row) {
        return "A write's reply cannot carry " + row.owner().name() + "'s private marker, so Check access cannot "
                + "confirm it.";
    }

    static String privateMarkerFor(AccessRow row) {
        return "a private marker for " + row.owner().name() + " on the Users tab";
    }

    private static boolean sameResult(AccessCell cell) {
        return cell.outcome().filter(AccessOutcome.SAME_RESULT::equals).isPresent();
    }

    static boolean ownerMarked(AccessRow row) {
        return row.owner().privateMarker().filter(marker -> !marker.isBlank()).isPresent();
    }
}
