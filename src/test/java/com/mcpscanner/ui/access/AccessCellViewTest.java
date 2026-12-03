package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessFixtures;
import com.mcpscanner.access.AccessMatrix;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.checks.api.AccessFinding;
import com.mcpscanner.checks.api.AccessOutcome;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalRole;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.BOB;
import static com.mcpscanner.access.AccessFixtures.CAROL;
import static com.mcpscanner.access.AccessFixtures.readOnlyTool;
import static com.mcpscanner.access.AccessFixtures.toolKey;
import static org.assertj.core.api.Assertions.assertThat;

class AccessCellViewTest {

    private static final String LISTED = " · in its own list";

    @Test
    void aSameResultIsAFullSymbol() {
        assertThat(bobAfter(AccessOutcome.SAME_RESULT))
                .isEqualTo(new AccessCellView(CellSymbol.FULL, CellTone.NONE, "Same result as Primary" + LISTED));
    }

    @Test
    void aDifferentResultIsAHalfSymbol() {
        assertThat(bobAfter(AccessOutcome.DIFFERENT_RESULT))
                .isEqualTo(new AccessCellView(CellSymbol.HALF, CellTone.NONE, "Succeeded, different result" + LISTED));
    }

    @Test
    void aRefusalIsAnEmptySymbol() {
        assertThat(bobAfter(AccessOutcome.REFUSED))
                .isEqualTo(new AccessCellView(CellSymbol.EMPTY, CellTone.NONE, "Refused" + LISTED));
    }

    @Test
    void notCheckedNotComparedSkippedAndNoAnswerAreDashes() {
        assertThat(view(everyoneListsSearch(BOB), new AccessColumn.Identity(BOB)))
                .isEqualTo(new AccessCellView(CellSymbol.DASH, CellTone.NONE, "Not checked" + LISTED));
        assertThat(bobAfter(AccessOutcome.NOT_RUN))
                .isEqualTo(new AccessCellView(CellSymbol.DASH, CellTone.NONE, "Not compared" + LISTED));
        assertThat(bobAfter(AccessOutcome.SKIPPED_WRITE))
                .isEqualTo(new AccessCellView(CellSymbol.DASH, CellTone.NONE, "Not replayed: it may write" + LISTED));
        assertThat(bobAfter(AccessOutcome.ERROR))
                .isEqualTo(new AccessCellView(CellSymbol.DASH, CellTone.NONE, "No answer" + LISTED));
    }

    @Test
    void aReportedCellIsAnIssue() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("search"), BOB.id(),
                new AccessFinding(AccessFinding.Kind.OPERATION_LEVEL, "Operation-level: bob"));

        assertThat(view(matrix, new AccessColumn.Identity(BOB))).isEqualTo(new AccessCellView(CellSymbol.FULL,
                CellTone.ISSUE, "Same result as Primary, issue reported" + LISTED));
    }

    @Test
    void aSimilarResultWithAPossibleFindingIsAFullSymbolAndAPossibleLeak() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SIMILAR_RESULT);
        matrix.recordFinding(toolKey("search"), BOB.id(),
                new AccessFinding(AccessFinding.Kind.POSSIBLE_OBJECT_LEVEL, "Object-level: bob (Tentative)"));

        assertThat(view(matrix, new AccessColumn.Identity(BOB))).isEqualTo(new AccessCellView(CellSymbol.FULL,
                CellTone.POSSIBLE_LEAK, "Nearly the same result as Primary, possible leak" + LISTED));
    }

    @Test
    void aLowerUserWithAnUnconfirmedSameResultIsAnAllowedQuestion() {
        AccessMatrix matrix = everyoneListsSearch(CAROL);
        matrix.record(toolKey("search"), CAROL.id(), AccessOutcome.SAME_RESULT);

        assertThat(view(matrix, new AccessColumn.Identity(CAROL))).isEqualTo(new AccessCellView(CellSymbol.FULL,
                CellTone.ALLOWED, "Same result as Primary, allowed?" + LISTED));
    }

    @Test
    void theBaselineCellIsFullOnceTheItemIsChecked() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        AccessColumn baseline = new AccessColumn.Identity(ALICE, true, List.of());

        assertThat(view(matrix, baseline)).isEqualTo(new AccessCellView(CellSymbol.DASH, CellTone.NONE,
                "Baseline" + LISTED));
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.REFUSED);
        assertThat(view(matrix, baseline)).isEqualTo(new AccessCellView(CellSymbol.FULL, CellTone.NONE,
                "Baseline" + LISTED));
    }

    @Test
    void aUserWithTheBaselinesLoginIsADash() {
        Principal sameAccount = new Principal("user", "User", PrincipalRole.PEER, ALICE.credentialHeaders(),
                Optional.empty(), Map.of());

        assertThat(view(everyoneListsSearch(sameAccount), new AccessColumn.Identity(sameAccount)))
                .isEqualTo(new AccessCellView(CellSymbol.DASH, CellTone.NONE, "Same login as Primary, not compared"));
    }

    @Test
    void anUnconfirmedSyntheticSameResultIsAnAllowedQuestion() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.recordAnonymous(toolKey("search"), AccessOutcome.SAME_RESULT);

        assertThat(view(matrix, new AccessColumn.Anonymous()))
                .isEqualTo(new AccessCellView(CellSymbol.FULL, CellTone.ALLOWED, "Same result as Primary, allowed?"));
    }

    @Test
    void theItemAndResultColumnsHaveNoSymbol() {
        assertThat(view(everyoneListsSearch(BOB), new AccessColumn.Item()))
                .isEqualTo(new AccessCellView(CellSymbol.DASH, CellTone.NONE, ""));
    }

    private static AccessCellView bobAfter(AccessOutcome outcome) {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.record(toolKey("search"), BOB.id(), outcome);
        return view(matrix, new AccessColumn.Identity(BOB));
    }

    private static AccessCellView view(AccessMatrix matrix, AccessColumn column) {
        AccessRow row = matrix.snapshot().rows().get(0);
        return AccessCellView.of(row, column);
    }

    static AccessMatrix everyoneListsSearch(Principal compared) {
        return new AccessFixtures().compare(compared)
                .lists(ALICE, List.of(readOnlyTool("search")), List.of())
                .lists(compared, List.of(readOnlyTool("search")), List.of()).matrix();
    }
}
