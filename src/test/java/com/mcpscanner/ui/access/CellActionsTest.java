package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessMatrix;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.access.AccessSnapshot;
import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.checks.api.AccessFinding;
import com.mcpscanner.checks.api.AccessOutcome;
import com.mcpscanner.checks.api.PrincipalRole;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.BOB;
import static com.mcpscanner.access.AccessFixtures.CAROL;
import static com.mcpscanner.access.AccessFixtures.toolKey;
import static com.mcpscanner.ui.access.AccessCellViewTest.everyoneListsSearch;
import static org.assertj.core.api.Assertions.assertThat;

class CellActionsTest {

    private static final CellActions ONLY_NOT_A_PROBLEM = new CellActions(true, Optional.empty(), Optional.empty());

    @Test
    void anIssueOnTheItemOffersOnlyNotAProblem() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("search"), BOB.id(),
                new AccessFinding(AccessFinding.Kind.OPERATION_LEVEL, "Operation-level: bob"));

        assertThat(actions(matrix, new AccessColumn.Item())).isEqualTo(ONLY_NOT_A_PROBLEM);
    }

    @Test
    void aLowerUserAllowedUnderAnInferredExpectationOffersEveryButton() {
        AccessMatrix matrix = carolGetsTheSameResult();

        assertThat(actions(matrix, new AccessColumn.Identity(CAROL)))
                .isEqualTo(new CellActions(true, Optional.of(AccessExpectation.NOT_LOWER), Optional.of(CAROL)));
    }

    @Test
    void aStoredExpectationThatAlreadyForbidsTheRoleOffersNoRefusal() {
        AccessMatrix matrix = everyoneListsSearch(CAROL);
        matrix.setExpectation(toolKey("search"), AccessExpectation.NOT_LOWER);
        matrix.record(toolKey("search"), CAROL.id(), AccessOutcome.SAME_RESULT);

        assertThat(actions(matrix, new AccessColumn.Identity(CAROL)))
                .isEqualTo(new CellActions(true, Optional.empty(), Optional.of(CAROL)));
    }

    @Test
    void theBaselineCellOffersNoPairAndNoRefusal() {
        assertThat(actions(carolGetsTheSameResult(), new AccessColumn.Identity(ALICE, true, List.of())))
                .isEqualTo(ONLY_NOT_A_PROBLEM);
    }

    @Test
    void aSyntheticCellOffersNoPairAndNoRefusal() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.recordAnonymous(toolKey("search"), AccessOutcome.SAME_RESULT);

        assertThat(actions(matrix, new AccessColumn.Anonymous())).isEqualTo(ONLY_NOT_A_PROBLEM);
    }

    @Test
    void anItemAlreadyMarkedNotAProblemOrAsExpectedDoesNotOfferItAgain() {
        AccessMatrix shared = carolGetsTheSameResult();
        shared.setExpectation(toolKey("search"), AccessExpectation.SHARED_BY_DESIGN);
        AccessMatrix fine = everyoneListsSearch(BOB);
        fine.record(toolKey("search"), BOB.id(), AccessOutcome.REFUSED);

        assertThat(actions(shared, new AccessColumn.Item()).notAProblem()).isFalse();
        assertThat(actions(fine, new AccessColumn.Identity(BOB)))
                .isEqualTo(new CellActions(false, Optional.empty(), Optional.of(BOB)));
    }

    @Test
    void refusingARoleForbidsItAndEveryoneBelow() {
        assertThat(CellActions.refusing(PrincipalRole.LOWER)).isEqualTo(AccessExpectation.NOT_LOWER);
        assertThat(CellActions.refusing(PrincipalRole.PEER)).isEqualTo(AccessExpectation.HIGHER_ONLY);
        assertThat(CellActions.refusing(PrincipalRole.PRIMARY)).isEqualTo(AccessExpectation.HIGHER_ONLY);
        assertThat(CellActions.refusing(PrincipalRole.HIGHER)).isEqualTo(AccessExpectation.OWNER_ONLY);
        assertThat(PrincipalRole.values()).allSatisfy(role -> assertThat(CellActions.refusing(role).forbids(role)).isTrue());
    }

    private static AccessMatrix carolGetsTheSameResult() {
        AccessMatrix matrix = everyoneListsSearch(CAROL);
        matrix.record(toolKey("search"), CAROL.id(), AccessOutcome.SAME_RESULT);
        return matrix;
    }

    private static CellActions actions(AccessMatrix matrix, AccessColumn column) {
        AccessSnapshot snapshot = matrix.snapshot();
        AccessRow row = snapshot.rows().get(0);
        return CellActions.of(row, snapshot.result(row), column);
    }
}
