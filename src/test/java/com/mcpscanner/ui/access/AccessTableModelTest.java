package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessFilter;
import com.mcpscanner.access.AccessFixtures;
import com.mcpscanner.access.AccessMatrix;
import com.mcpscanner.access.AccessResult;
import com.mcpscanner.access.AccessSnapshot;
import com.mcpscanner.checks.api.AccessFinding;
import com.mcpscanner.checks.api.AccessOutcome;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Set;
import java.util.stream.IntStream;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.BOB;
import static com.mcpscanner.access.AccessFixtures.tool;
import static com.mcpscanner.access.AccessFixtures.toolKey;
import static org.assertj.core.api.Assertions.assertThat;

class AccessTableModelTest {

    private final AccessTableModel model = new AccessTableModel();

    @Test
    void marksTheColumnOfAUserCollectingFoundNoIdsFor() {
        model.show(snapshot(), AccessFilter.ALL, new AccessColumns(Set.of(BOB.id()), Set.of()));

        assertThat(model.getColumnName(4)).isEqualTo("bob · no IDs");
        assertThat(model.columnAt(4).note()).contains(AccessColumn.Identity.WITHOUT_IDS_NOTE);
        assertThat(model.columnAt(4).flagged()).isTrue();
        assertThat(model.getColumnName(3)).isEqualTo("Primary · baseline");
        assertThat(model.columnAt(3).note()).isEmpty();
    }

    @Test
    void clearingTheMarkChangesTheHeader() {
        model.show(snapshot(), AccessFilter.ALL, new AccessColumns(Set.of(BOB.id()), Set.of()));
        model.show(snapshot(), AccessFilter.ALL, AccessColumns.plain());

        assertThat(model.getColumnName(4)).isEqualTo("bob");
    }

    @Test
    void onlyTheTickColumnIsEditable() {
        model.show(snapshot(), AccessFilter.ALL, AccessColumns.plain());

        assertThat(IntStream.range(0, model.getColumnCount()).filter(column -> model.isCellEditable(0, column)))
                .containsExactly(AccessTableModel.TICK_COLUMN);
    }

    @Test
    void showsProblemRowsFirstAndFiltersByResult() {
        AccessMatrix matrix = matrix();
        matrix.record(toolKey("delete"), BOB.id(), AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("delete"), BOB.id(),
                new AccessFinding(AccessFinding.Kind.OPERATION_LEVEL, "Operation-level: bob"));

        model.show(matrix.snapshot(), AccessFilter.ALL, AccessColumns.plain());
        assertThat(names()).containsExactly("delete", "search");
        assertThat(model.resultAt(0)).isEqualTo(AccessResult.ISSUE);

        model.show(matrix.snapshot(), AccessFilter.NOT_CHECKED, AccessColumns.plain());
        assertThat(names()).containsExactly("search");
    }

    private List<String> names() {
        return IntStream.range(0, model.getRowCount()).mapToObj(model::rowAt)
                .map(row -> row.item().key().name()).toList();
    }

    private static AccessSnapshot snapshot() {
        return matrix().snapshot();
    }

    private static AccessMatrix matrix() {
        return new AccessFixtures().compare(BOB)
                .lists(ALICE, List.of(tool("search"), tool("delete")), List.of())
                .lists(BOB, List.of(tool("search"), tool("delete")), List.of()).matrix();
    }
}
