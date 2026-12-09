package com.mcpscanner.ui.access;

import com.mcpscanner.identity.EnteredValue;
import com.mcpscanner.identity.Identity;
import com.mcpscanner.identity.IdentityAuthKind;
import com.mcpscanner.identity.IdentityRole;
import com.mcpscanner.identity.MinedSource;
import com.mcpscanner.identity.MinedValue;
import com.mcpscanner.identity.OwnedValue;
import com.mcpscanner.identity.OwnedValues;
import com.mcpscanner.identity.ValueScope;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class CollectedCountsTest {

    private static final Identity ALICE = user("alice", mined("a-1", ValueScope.PRIVATE),
            mined("a-2", ValueScope.ATTRIBUTED), mined("team", ValueScope.SHARED), new EnteredValue("doc_id", "typed"));
    private static final Identity BOB = user("bob", mined("team", ValueScope.SHARED));

    @Test
    void countsEveryUsersCollectedIdsAndSplitsThemIntoPrivateAndShared() {
        CollectedCounts counts = CollectedCounts.of(List.of(ALICE, BOB));

        assertThat(counts.total()).isEqualTo(4);
        assertThat(counts.parts()).containsExactly("4 IDs", "2 private", "2 shared");
    }

    @Test
    void aSingleIdIsNotPlural() {
        assertThat(CollectedCounts.of(List.of(BOB)).parts()).containsExactly("1 ID", "0 private", "1 shared");
    }

    @Test
    void enteredValuesAreNotCounted() {
        assertThat(CollectedCounts.of(List.of(user("carol", new EnteredValue("doc_id", "typed")))).total()).isZero();
    }

    @Test
    void eachUserChoiceShowsHowManyIdsWereCollectedForThem() {
        assertThat(UserChoice.of(ALICE)).hasToString("alice (3)");
        assertThat(UserChoice.of(BOB)).hasToString("bob (1)");
    }

    private static Identity user(String name, OwnedValue... values) {
        return Identity.create(name, IdentityRole.PEER, IdentityAuthKind.BEARER)
                .withOwnedValues(OwnedValues.of(List.of(values)));
    }

    private static MinedValue mined(String value, ValueScope scope) {
        return new MinedValue("doc_id", value, new MinedSource("tools/call list", "items[0].id"), scope);
    }
}
