package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessFixtures;
import com.mcpscanner.access.AccessMatrix;
import com.mcpscanner.checks.api.AccessFinding;
import com.mcpscanner.checks.api.AccessOutcome;
import org.junit.jupiter.api.Test;

import java.util.List;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.BOB;
import static com.mcpscanner.access.AccessFixtures.tool;
import static com.mcpscanner.access.AccessFixtures.toolKey;
import static org.assertj.core.api.Assertions.assertThat;

class AccessCountsTextTest {

    @Test
    void disconnectedSaysToConnectAndCountsNothing() {
        AccessMatrix matrix = new AccessFixtures().compare(BOB).matrix();

        assertThat(AccessCountsText.items(matrix.snapshot())).isEqualTo(AccessCountsText.DISCONNECTED);
        assertThat(AccessCountsText.counts(matrix.snapshot())).isEmpty();
    }

    @Test
    void countsItemsInTheSingularAndThePlural() {
        assertThat(AccessCountsText.items(matrix("a").snapshot())).isEqualTo("1 item");
        assertThat(AccessCountsText.items(matrix("a", "b", "c").snapshot())).isEqualTo("3 items");
    }

    @Test
    void omitsResultsNoRowHas() {
        assertThat(texts(matrix("a", "b"))).containsExactly("2 not checked");
    }

    @Test
    void namesOneAndSeveralOfEachResult() {
        AccessMatrix matrix = matrix("a", "b", "c", "d", "e");
        report(matrix, "a");
        report(matrix, "b");
        possibleLeak(matrix, "c");
        matrix.record(toolKey("d"), BOB.id(), AccessOutcome.REFUSED);

        assertThat(texts(matrix)).containsExactly("2 issues", "1 possible leak", "1 as expected", "1 not checked");
    }

    @Test
    void countsSeveralPossibleLeaksInThePlural() {
        AccessMatrix matrix = matrix("a", "b");
        possibleLeak(matrix, "a");
        possibleLeak(matrix, "b");
        report(matrix, "b");

        assertThat(texts(matrix)).containsExactly("1 issue", "1 possible leak");
    }

    private static List<String> texts(AccessMatrix matrix) {
        return AccessCountsText.counts(matrix.snapshot()).stream().map(AccessCountsText.Count::text).toList();
    }

    private static void report(AccessMatrix matrix, String tool) {
        matrix.record(toolKey(tool), BOB.id(), AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey(tool), BOB.id(),
                new AccessFinding(AccessFinding.Kind.OPERATION_LEVEL, "Operation-level: bob"));
    }

    private static void possibleLeak(AccessMatrix matrix, String tool) {
        matrix.record(toolKey(tool), BOB.id(), AccessOutcome.SIMILAR_RESULT);
        matrix.recordFinding(toolKey(tool), BOB.id(),
                new AccessFinding(AccessFinding.Kind.POSSIBLE_OBJECT_LEVEL, "Object-level: bob (Tentative)"));
    }

    private static AccessMatrix matrix(String... tools) {
        List<com.mcpscanner.mcp.McpToolDefinition> listed = java.util.Arrays.stream(tools)
                .map(AccessFixtures::tool).toList();
        return new AccessFixtures().compare(BOB).lists(ALICE, listed, List.of()).lists(BOB, listed, List.of()).matrix();
    }
}
