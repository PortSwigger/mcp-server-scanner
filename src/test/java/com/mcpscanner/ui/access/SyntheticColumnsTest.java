package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessFilter;
import com.mcpscanner.access.AccessFixtures;
import com.mcpscanner.access.AccessMatrix;
import com.mcpscanner.access.AccessResult;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.checks.api.AccessOutcome;
import com.mcpscanner.checks.api.Principal;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.readOnlyTool;
import static com.mcpscanner.access.AccessFixtures.toolKey;
import static org.assertj.core.api.Assertions.assertThat;

class SyntheticColumnsTest {

    private static final Principal FAKE_TOKEN = Principal.fakeToken(Map::of);

    @Test
    void noCredentialAndFakeTokenColumnsFollowTheUsersAndEndBeforeTheSpacer() {
        AccessTableModel model = new AccessTableModel();

        model.show(fakeTokenListsAndReaches().snapshot(), AccessFilter.ALL, AccessColumns.plain());

        assertThat(model.getColumnName(4)).isEqualTo("No credential");
        assertThat(model.getColumnName(5)).isEqualTo("Fake token");
        assertThat(model.columnAt(6)).isInstanceOf(AccessColumn.Spacer.class);
    }

    @Test
    void theFakeTokenCellShowsItsListingAndCallOutcome() {
        AccessRow row = row(fakeTokenListsAndReaches());

        assertThat(AccessCellView.of(row, new AccessColumn.FakeToken())).isEqualTo(new AccessCellView(
                CellSymbol.FULL, CellTone.ALLOWED, "Same result as Primary, allowed? · in its own list"));
        assertThat(AccessCellView.of(row, new AccessColumn.Anonymous())).isEqualTo(new AccessCellView(
                CellSymbol.EMPTY, CellTone.NONE, "Refused · not in its own list"));
    }

    @Test
    void theFakeTokenDetailSaysTheFakeTokenGotTheSameResult() {
        AccessRow row = row(fakeTokenListsAndReaches());

        assertThat(AccessDetailText.describe(row, AccessResult.ALLOWED, new AccessColumn.FakeToken()))
                .startsWith("search with the fake token: same result as Primary.")
                .contains("Fake token has this tool in its own list.")
                .contains(AccessDetailText.NOT_A_PROBLEM);
    }

    private static AccessRow row(AccessMatrix matrix) {
        return matrix.snapshot().rows().get(0);
    }

    private static AccessMatrix fakeTokenListsAndReaches() {
        AccessMatrix matrix = new AccessFixtures()
                .lists(ALICE, List.of(readOnlyTool("search")), List.of())
                .lists(Principal.anonymous(), List.of(), List.of())
                .lists(FAKE_TOKEN, List.of(readOnlyTool("search")), List.of())
                .matrix();
        matrix.recordAnonymous(toolKey("search"), AccessOutcome.REFUSED);
        matrix.record(toolKey("search"), Principal.FAKE_TOKEN_ID, AccessOutcome.SAME_RESULT);
        return matrix;
    }

    @org.junit.jupiter.api.Test
    void aSyntheticColumnsNoteExplainsItWithoutRepeatingItsTitle() {
        assertThat(new AccessColumn.Anonymous().note()).hasValue("No credentials sent");
        assertThat(new AccessColumn.FakeToken().note()).hasValue("An invalid token the server never issued");
    }
}
