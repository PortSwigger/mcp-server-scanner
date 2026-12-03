package com.mcpscanner.access;

import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.checks.api.AccessFinding;
import com.mcpscanner.checks.api.AccessOutcome;
import com.mcpscanner.checks.api.Principal;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.BOB;
import static com.mcpscanner.access.AccessFixtures.CAROL;
import static com.mcpscanner.access.AccessFixtures.DAVE;
import static com.mcpscanner.access.AccessFixtures.tool;
import static com.mcpscanner.access.AccessFixtures.toolKey;
import static org.assertj.core.api.Assertions.assertThat;

class AccessCellInvariantTest {

    private static final String ITEM = "get_document";
    private static final List<Principal> IDENTITIES = List.of(BOB, CAROL, DAVE);

    @Test
    void everyCellIsAnAnomalyExactlyWhenAnIssueWasReportedForIt() {
        for (CellState state : states()) {
            AccessRow row = state.row();

            for (Principal identity : IDENTITIES) {
                AccessCell cell = row.cell(identity.id());
                assertThat(cell.anomaly()).as(state + " as " + identity.name()).isEqualTo(cell.reported());
            }
            AccessCell anonymous = row.anonymous();
            assertThat(anonymous.anomaly()).as(state + " without credentials").isEqualTo(anonymous.reported());
        }
    }

    @Test
    void aForbiddenSameResultWithoutAnIssueIsAlwaysUnconfirmedNeverSilent() {
        for (CellState state : states()) {
            AccessRow row = state.row();

            for (Principal identity : IDENTITIES) {
                AccessCell cell = row.cell(identity.id());
                boolean forbiddenUnreported = row.expectation().forbids(identity.role()) && cell.unreportedSameResult();
                assertThat(!forbiddenUnreported || row.unconfirmedSameResult(identity))
                        .as(state + " as " + identity.name()).isTrue();
            }
            boolean anonymousUnreported = row.expectation() != AccessExpectation.SHARED_BY_DESIGN
                    && row.anonymous().unreportedSameResult();
            assertThat(!anonymousUnreported || row.unconfirmedSyntheticSameResult(Principal.ANONYMOUS_ID))
                    .as(state + " without credentials").isTrue();
        }
    }

    @Test
    void theIssueCountIsTheNumberOfRowsWithAReportedIssue() {
        AccessMatrix matrix = new AccessFixtures().compare(BOB, CAROL)
                .lists(ALICE, List.of(tool("a"), tool("b"), tool("c")), List.of()).matrix();
        reported(matrix, "a", BOB.id(), AccessFinding.Kind.OPERATION_LEVEL);
        reported(matrix, "a", CAROL.id(), AccessFinding.Kind.OBJECT_LEVEL);
        reported(matrix, "b", Principal.ANONYMOUS_ID, AccessFinding.Kind.OBJECT_LEVEL);
        reported(matrix, "c", BOB.id(), AccessFinding.Kind.POSSIBLE_OBJECT_LEVEL);

        AccessSnapshot snapshot = matrix.snapshot();

        assertThat(snapshot.rowsWithIssues()).isEqualTo(2);
        assertThat(snapshot.anomalies()).isEqualTo(3);
    }

    private static void reported(AccessMatrix matrix, String item, String principalId, AccessFinding.Kind kind) {
        matrix.recordFinding(toolKey(item), principalId, new AccessFinding(kind, kind.name()));
    }

    private static List<CellState> states() {
        List<CellState> states = new ArrayList<>();
        for (AccessExpectation expectation : AccessExpectation.values()) {
            for (Optional<AccessOutcome> outcome : outcomes()) {
                for (Optional<AccessFinding.Kind> finding : findings()) {
                    states.add(new CellState(expectation, outcome, finding));
                }
            }
        }
        return states;
    }

    private static List<Optional<AccessOutcome>> outcomes() {
        return Stream.concat(Stream.of(Optional.<AccessOutcome>empty()),
                Arrays.stream(AccessOutcome.values()).map(Optional::of)).toList();
    }

    private static List<Optional<AccessFinding.Kind>> findings() {
        return Stream.concat(Stream.of(Optional.<AccessFinding.Kind>empty()),
                Arrays.stream(AccessFinding.Kind.values()).map(Optional::of)).toList();
    }

    private record CellState(AccessExpectation expectation, Optional<AccessOutcome> outcome,
                             Optional<AccessFinding.Kind> finding) {

        AccessRow row() {
            AccessMatrix matrix = new AccessFixtures().compare(BOB, CAROL, DAVE)
                    .lists(ALICE, List.of(tool(ITEM)), List.of()).matrix();
            matrix.setExpectation(toolKey(ITEM), expectation);
            outcome.ifPresent(value -> {
                IDENTITIES.forEach(identity -> matrix.record(toolKey(ITEM), identity.id(), value));
                matrix.recordAnonymous(toolKey(ITEM), value);
            });
            finding.ifPresent(kind -> {
                IDENTITIES.forEach(identity -> reported(matrix, ITEM, identity.id(), kind));
                reported(matrix, ITEM, Principal.ANONYMOUS_ID, kind);
            });
            return matrix.snapshot().rows().get(0);
        }
    }
}
