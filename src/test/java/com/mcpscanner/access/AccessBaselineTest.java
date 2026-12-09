package com.mcpscanner.access;

import com.mcpscanner.checks.api.AccessOutcome;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.BOB;
import static com.mcpscanner.access.AccessFixtures.CAROL;
import static com.mcpscanner.access.AccessFixtures.tool;
import static com.mcpscanner.access.AccessFixtures.toolKey;
import static org.assertj.core.api.Assertions.assertThat;

class AccessBaselineTest {

    @Test
    void thePrimaryUserIsTheBaselineUntilAnotherIsChosen() {
        AccessSnapshot snapshot = matrix().snapshot();

        assertThat(snapshot.baseline()).contains(ALICE);
        assertThat(snapshot.rows()).allSatisfy(row -> assertThat(row.owner()).isEqualTo(ALICE));
        assertThat(snapshot.comparedIdentities()).containsExactly(BOB, CAROL);
    }

    @Test
    void choosingAnotherBaselineMakesItTheOwnerOfEveryItemItLists() {
        AccessMatrix matrix = matrix();

        matrix.setBaseline(BOB.id());

        AccessSnapshot snapshot = matrix.snapshot();
        assertThat(snapshot.baseline()).contains(BOB);
        assertThat(snapshot.rows()).extracting(row -> row.item().key().name() + "=" + row.owner().name())
                .containsExactly("search=" + BOB.name(), "admin=" + ALICE.name());
        assertThat(snapshot.comparedIdentities()).containsExactly(ALICE, CAROL);
    }

    @Test
    void changingTheBaselineMarksEveryResultStaleRatherThanRecalculatingIt() {
        AccessMatrix matrix = matrix();
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SAME_RESULT);
        AtomicInteger notified = new AtomicInteger();
        matrix.addListener(notified::incrementAndGet);

        matrix.setBaseline(BOB.id());

        assertThat(matrix.snapshot().checked()).isFalse();
        assertThat(notified).hasValue(1);
    }

    @Test
    void choosingTheSameBaselineAgainKeepsTheResults() {
        AccessMatrix matrix = matrix();
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SAME_RESULT);

        matrix.setBaseline(ALICE.id());

        assertThat(matrix.snapshot().checked()).isTrue();
    }

    @Test
    void aBaselineThatLeftTheRosterFallsBackToThePrimaryUser() {
        AccessMatrix matrix = matrix();
        matrix.setBaseline("gone");

        assertThat(matrix.snapshot().baseline()).contains(ALICE);
    }

    private static AccessMatrix matrix() {
        return new AccessFixtures().compare(BOB, CAROL)
                .lists(ALICE, List.of(tool("search"), tool("admin")), List.of())
                .lists(BOB, List.of(tool("search")), List.of())
                .lists(CAROL, List.of(tool("search")), List.of()).matrix();
    }
}
