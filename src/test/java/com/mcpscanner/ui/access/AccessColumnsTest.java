package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessFixtures;
import com.mcpscanner.access.AccessSnapshot;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalRole;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.BOB;
import static com.mcpscanner.access.AccessFixtures.CAROL;
import static com.mcpscanner.access.AccessFixtures.DAVE;
import static com.mcpscanner.access.AccessFixtures.tool;
import static org.assertj.core.api.Assertions.assertThat;

class AccessColumnsTest {

    @Test
    void ordersResultItemBaselineComparedUsersSyntheticCallersAndTheSpacer() {
        List<AccessColumn> columns = AccessColumns.plain().of(snapshot(BOB, CAROL, DAVE));

        assertThat(columns).extracting(AccessColumn::title).containsExactly("Check", "Result", "Item", "Primary · baseline",
                "bob", "carol · lower", "dave · higher", "No credential", "Fake token", "");
        assertThat(columns.get(columns.size() - 1)).isInstanceOf(AccessColumn.Spacer.class);
        assertThat(columns).filteredOn(AccessColumn::angled).hasSize(6);
    }

    @Test
    void namesEveryProblemOfAUserInItsTitle() {
        Principal sameAccount = new Principal("user", "User", PrincipalRole.PEER, ALICE.credentialHeaders(),
                Optional.empty(), Map.of());
        AccessColumns columns = new AccessColumns(Set.of(CAROL.id()), Set.of(CAROL.id()));

        assertThat(columns.of(snapshot(sameAccount, CAROL))).extracting(AccessColumn::title)
                .contains("User · same login as Primary", "carol · lower · could not sign in · no IDs");
        assertThat(columns.of(snapshot(sameAccount, CAROL))).filteredOn(AccessColumn::flagged)
                .extracting(AccessColumn::title).hasSize(2);
    }

    @Test
    void aChosenBaselineComesFirstAndThePrimaryUserBecomesAComparedUser() {
        AccessFixtures fixtures = everyoneListsSearch(BOB, CAROL);
        var matrix = fixtures.matrix();
        matrix.setBaseline(BOB.id());

        assertThat(AccessColumns.plain().of(matrix.snapshot())).extracting(AccessColumn::title)
                .containsSubsequence("bob · baseline", "Primary", "carol · lower");
    }

    @Test
    void levelsAreRelativeToTheChosenBaseline() {
        var matrix = everyoneListsSearch(BOB, CAROL, DAVE).matrix();
        matrix.setBaseline(DAVE.id());

        assertThat(AccessColumns.plain().of(matrix.snapshot())).extracting(AccessColumn::title)
                .containsSubsequence("dave · baseline", "Primary · lower", "bob · lower", "carol · lower");
    }

    private static AccessSnapshot snapshot(Principal... compared) {
        return everyoneListsSearch(compared).matrix().snapshot();
    }

    private static AccessFixtures everyoneListsSearch(Principal... compared) {
        AccessFixtures fixtures = new AccessFixtures().compare(compared)
                .lists(ALICE, List.of(tool("search")), List.of());
        for (Principal principal : compared) {
            fixtures.lists(principal, List.of(tool("search")), List.of());
        }
        return fixtures;
    }
}
