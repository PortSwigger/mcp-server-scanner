package com.mcpscanner.access;

import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.checks.api.AccessFinding;
import com.mcpscanner.checks.api.AccessOutcome;
import com.mcpscanner.checks.api.Principal;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.BOB;
import static com.mcpscanner.access.AccessFixtures.tool;
import static com.mcpscanner.access.AccessFixtures.toolKey;
import static org.assertj.core.api.Assertions.assertThat;

class AccessMatrixSyntheticTest {

    private static final Principal NO_CREDENTIAL = Principal.anonymous();
    private static final Principal FAKE_TOKEN = Principal.fakeToken(Map::of);

    @Test
    void aToolOnlyTheFakeTokenListsGetsARowOwnedByThePrimary() {
        AccessMatrix matrix = new AccessFixtures().compare(BOB)
                .lists(ALICE, List.of(tool("search")), List.of())
                .lists(BOB, List.of(tool("search")), List.of())
                .lists(FAKE_TOKEN, List.of(tool("search"), tool("list_users")), List.of())
                .matrix();

        AccessRow row = matrix.row(toolKey("list_users")).orElseThrow();

        assertThat(matrix.snapshot().rows()).extracting(each -> each.item().key().name())
                .containsExactly("search", "list_users");
        assertThat(row.owner()).isEqualTo(ALICE);
        assertThat(row.cell(ALICE.id()).listing()).isEqualTo(ListingState.HIDDEN);
        assertThat(row.cell(BOB.id()).listing()).isEqualTo(ListingState.HIDDEN);
        assertThat(row.synthetic(Principal.FAKE_TOKEN_ID).listing()).isEqualTo(ListingState.LISTED);
        assertThat(row.item().tool()).isPresent();
    }

    @Test
    void theMatrixShowsOnlyTheSyntheticPrincipalsItIsGiven() {
        AccessMatrix matrix = new AccessFixtures().compare(BOB)
                .lists(ALICE, List.of(tool("search")), List.of())
                .lists(FAKE_TOKEN, List.of(tool("search"), tool("list_users")), List.of())
                .matrix(List.of(NO_CREDENTIAL));

        assertThat(matrix.snapshot().rows()).extracting(each -> each.item().key().name()).containsExactly("search");
        assertThat(matrix.row(toolKey("list_users"))).isEmpty();
    }

    @Test
    void syntheticCellsShowListedAndHiddenFromTheirOwnListings() {
        AccessRow row = singleRow(new AccessFixtures()
                .lists(ALICE, List.of(tool("search")), List.of())
                .lists(NO_CREDENTIAL, List.of(), List.of())
                .lists(FAKE_TOKEN, List.of(tool("search")), List.of()));

        assertThat(row.anonymous().listing()).isEqualTo(ListingState.HIDDEN);
        assertThat(row.synthetic(Principal.FAKE_TOKEN_ID).listing()).isEqualTo(ListingState.LISTED);
    }

    @Test
    void syntheticCellsWithoutAListingShowNoListing() {
        AccessRow row = singleRow(new AccessFixtures().lists(ALICE, List.of(tool("search")), List.of()));

        assertThat(row.anonymous().listing()).isEqualTo(ListingState.NO_LISTING);
        assertThat(row.synthetic(Principal.FAKE_TOKEN_ID).listing()).isEqualTo(ListingState.NO_LISTING);
    }

    @Test
    void theFakeTokenCellShowsItsOwnCallOutcome() {
        AccessMatrix matrix = new AccessFixtures().lists(ALICE, List.of(tool("search")), List.of()).matrix();

        matrix.record(toolKey("search"), Principal.FAKE_TOKEN_ID, AccessOutcome.SAME_RESULT);

        AccessRow row = matrix.snapshot().rows().get(0);
        assertThat(row.synthetic(Principal.FAKE_TOKEN_ID).outcome()).contains(AccessOutcome.SAME_RESULT);
        assertThat(row.synthetic(Principal.FAKE_TOKEN_ID).anomaly()).isFalse();
        assertThat(row.unconfirmedSyntheticSameResult(Principal.FAKE_TOKEN_ID)).isTrue();
        assertThat(row.cells()).doesNotContainKey(Principal.FAKE_TOKEN_ID);
    }

    @Test
    void aFakeTokenFindingIsShownOnItsCellAndCountedAsAnIssue() {
        AccessMatrix matrix = new AccessFixtures().lists(ALICE, List.of(tool("search")), List.of()).matrix();
        AccessFinding finding = new AccessFinding(AccessFinding.Kind.OPERATION_LEVEL, "Fake token accepted");

        matrix.record(toolKey("search"), Principal.FAKE_TOKEN_ID, AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("search"), Principal.FAKE_TOKEN_ID, finding);

        AccessRow row = matrix.snapshot().rows().get(0);
        assertThat(row.synthetic(Principal.FAKE_TOKEN_ID).findings()).containsExactly(finding);
        assertThat(row.synthetic(Principal.FAKE_TOKEN_ID).reportedExpectationBreach()).isTrue();
        assertThat(row.reported()).isTrue();
    }

    @Test
    void aNoCredentialFindingIsShownOnTheAnonymousCellAndCountedAsAnIssue() {
        AccessMatrix matrix = new AccessFixtures().lists(ALICE, List.of(tool("search")), List.of()).matrix();
        AccessFinding finding = new AccessFinding(AccessFinding.Kind.OBJECT_LEVEL, "Owned data without credential");

        matrix.recordAnonymous(toolKey("search"), AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("search"), Principal.ANONYMOUS_ID, finding);

        AccessRow row = matrix.snapshot().rows().get(0);
        assertThat(row.anonymous().findings()).containsExactly(finding);
        assertThat(row.anonymous().anomaly()).isTrue();
        assertThat(row.reported()).isTrue();
    }

    @Test
    void anExpectationBreakingSyntheticFindingFlagsTheCellEvenWhenTheItemIsSharedByDesign() {
        AccessFixtures fixtures = new AccessFixtures().lists(ALICE, List.of(tool("search")), List.of());
        fixtures.expectations().store(toolKey("search"), AccessExpectation.SHARED_BY_DESIGN);
        AccessMatrix matrix = fixtures.matrix();

        matrix.record(toolKey("search"), Principal.FAKE_TOKEN_ID, AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("search"), Principal.FAKE_TOKEN_ID,
                new AccessFinding(AccessFinding.Kind.OPERATION_LEVEL, "Fake token accepted"));

        assertThat(matrix.snapshot().rows().get(0).synthetic(Principal.FAKE_TOKEN_ID).anomaly()).isTrue();
    }

    @Test
    void aNewNoCredentialCallClearsTheAnonymousCellsEarlierFindings() {
        AccessMatrix matrix = new AccessFixtures().lists(ALICE, List.of(tool("search")), List.of()).matrix();
        matrix.recordAnonymous(toolKey("search"), AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("search"), Principal.ANONYMOUS_ID,
                new AccessFinding(AccessFinding.Kind.OBJECT_LEVEL, "Owned data without credential"));

        matrix.recordAnonymous(toolKey("search"), AccessOutcome.REFUSED);

        AccessRow row = matrix.snapshot().rows().get(0);
        assertThat(row.anonymous().findings()).isEmpty();
        assertThat(row.reported()).isFalse();
    }

    private static AccessRow singleRow(AccessFixtures fixtures) {
        List<AccessRow> rows = fixtures.matrix().snapshot().rows();
        assertThat(rows).hasSize(1);
        return rows.get(0);
    }
}
