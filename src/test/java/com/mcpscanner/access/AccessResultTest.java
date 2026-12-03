package com.mcpscanner.access;

import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.checks.api.AccessFinding;
import com.mcpscanner.checks.api.AccessOutcome;
import com.mcpscanner.mcp.McpToolDefinition;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.BOB;
import static com.mcpscanner.access.AccessFixtures.CAROL;
import static com.mcpscanner.access.AccessFixtures.tool;
import static com.mcpscanner.access.AccessFixtures.toolKey;
import static org.assertj.core.api.Assertions.assertThat;

class AccessResultTest {

    private static final AccessFinding REPORTED = new AccessFinding(AccessFinding.Kind.OBJECT_LEVEL,
            "Object-level: bob received Primary's private marker");
    private static final AccessFinding POSSIBLE = new AccessFinding(AccessFinding.Kind.POSSIBLE_OBJECT_LEVEL,
            "Object-level: bob received a result nearly the same as Primary's (Tentative)");

    @Test
    void everyRowGetsOneResultAndProblemsSortFirst() {
        AccessMatrix matrix = fiveItems();

        AccessSnapshot snapshot = matrix.snapshot();

        assertThat(snapshot.rows(AccessFilter.ALL)).extracting(row -> row.item().key().name() + "=" + snapshot.result(row))
                .containsExactly("issue=ISSUE", "leak=POSSIBLE_LEAK", "allowed=ALLOWED", "fine=AS_EXPECTED",
                        "pending=NOT_CHECKED");
    }

    @Test
    void countsMatchTheRowsAndTheIssueCountMatchesTheTabTitle() {
        AccessSnapshot snapshot = fiveItems().snapshot();

        assertThat(snapshot.counts()).containsExactlyInAnyOrderEntriesOf(Map.of(AccessResult.ISSUE, 1L,
                AccessResult.POSSIBLE_LEAK, 1L, AccessResult.ALLOWED, 1L, AccessResult.AS_EXPECTED, 1L,
                AccessResult.NOT_CHECKED, 1L));
        assertThat(snapshot.counts().get(AccessResult.ISSUE)).isEqualTo(snapshot.rowsWithIssues());
    }

    @Test
    void problemsOnlyKeepsIssuesPossibleLeaksAndAllowedQuestions() {
        assertThat(fiveItems().snapshot().rows(AccessFilter.PROBLEMS)).extracting(row -> row.item().key().name())
                .containsExactly("issue", "leak", "allowed");
    }

    @Test
    void notCheckedKeepsOnlyRowsNothingHasReplayed() {
        assertThat(fiveItems().snapshot().rows(AccessFilter.NOT_CHECKED)).extracting(row -> row.item().key().name())
                .containsExactly("pending");
    }

    @Test
    void noCredentialGettingTheOwnersResultWithoutAnIssueIsAnAllowedQuestion() {
        AccessMatrix matrix = new AccessFixtures().compare(BOB)
                .lists(ALICE, List.of(tool("open")), List.of()).lists(BOB, List.of(tool("open")), List.of()).matrix();
        matrix.record(toolKey("open"), BOB.id(), AccessOutcome.DIFFERENT_RESULT);
        matrix.recordAnonymous(toolKey("open"), AccessOutcome.SAME_RESULT);

        AccessSnapshot snapshot = matrix.snapshot();

        assertThat(snapshot.result(snapshot.rows().get(0))).isEqualTo(AccessResult.ALLOWED);
    }

    @Test
    void notAProblemOnAPossibleLeakMakesItAsExpectedAtOnce() {
        AccessMatrix matrix = fiveItems();

        matrix.setExpectation(toolKey("leak"), AccessExpectation.SHARED_BY_DESIGN);

        AccessSnapshot snapshot = matrix.snapshot();
        assertThat(snapshot.rows(AccessFilter.ALL)).filteredOn(row -> row.item().key().name().equals("leak"))
                .singleElement().satisfies(row -> {
                    assertThat(snapshot.result(row)).isEqualTo(AccessResult.AS_EXPECTED);
                    assertThat(row.possibleLeak(row.cell(BOB.id()))).isFalse();
                });
    }

    @Test
    void onlyIssuesPossibleLeaksAndAllowedQuestionsAreProblems() {
        assertThat(List.of(AccessResult.values())).filteredOn(AccessResult::problem)
                .containsExactly(AccessResult.ISSUE, AccessResult.POSSIBLE_LEAK, AccessResult.ALLOWED);
    }

    private static AccessMatrix fiveItems() {
        List<McpToolDefinition> tools = List.of(tool("pending"), tool("fine"), tool("allowed"),
                tool("leak"), tool("issue"));
        AccessMatrix matrix = new AccessFixtures().compare(BOB, CAROL)
                .lists(ALICE, tools, List.of()).lists(BOB, tools, List.of()).lists(CAROL, tools, List.of()).matrix();
        matrix.record(toolKey("fine"), BOB.id(), AccessOutcome.DIFFERENT_RESULT);
        matrix.record(toolKey("allowed"), CAROL.id(), AccessOutcome.SAME_RESULT);
        matrix.record(toolKey("leak"), BOB.id(), AccessOutcome.SIMILAR_RESULT);
        matrix.recordFinding(toolKey("leak"), BOB.id(), POSSIBLE);
        matrix.record(toolKey("issue"), BOB.id(), AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("issue"), BOB.id(), REPORTED);
        return matrix;
    }
}
