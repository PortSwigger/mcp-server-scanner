package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessFixtures;
import com.mcpscanner.access.AccessMatrix;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.access.AccessSnapshot;
import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.checks.api.AccessFinding;
import com.mcpscanner.checks.api.AccessOutcome;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalRole;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.BOB;
import static com.mcpscanner.access.AccessFixtures.CAROL;
import static com.mcpscanner.access.AccessFixtures.readOnlyTool;
import static com.mcpscanner.access.AccessFixtures.toolKey;
import static org.assertj.core.api.Assertions.assertThat;

class AccessDetailTextTest {

    private static final AccessFinding OBJECT_LEVEL = new AccessFinding(AccessFinding.Kind.OBJECT_LEVEL,
            "Object-level: bob received Primary's private marker");
    private static final AccessFinding POSSIBLE = new AccessFinding(AccessFinding.Kind.POSSIBLE_OBJECT_LEVEL,
            "Object-level: bob received Primary's result for the same arguments (Tentative — no private marker "
                    + "configured for Primary)");

    @BeforeEach
    void installMontoya() {
        MontoyaTestFactory.install();
    }

    @Test
    void anObjectLevelIssuePointsToTheSiteMap() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("search"), BOB.id(), OBJECT_LEVEL);

        assertThat(identityDetail(matrix, BOB))
                .contains("Object-level: bob received Primary's private marker. Reported in Burp's site map.");
    }

    @Test
    void anOperationLevelIssuePointsToTheSiteMap() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("search"), BOB.id(),
                new AccessFinding(AccessFinding.Kind.OPERATION_LEVEL, "Operation-level: bob reached it"));

        assertThat(identityDetail(matrix, BOB)).contains("Operation-level: bob reached it. Reported in Burp's site map.");
    }

    @Test
    void aPossibleFindingIsShownAsUnconfirmedAndNotFiled() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("search"), BOB.id(), POSSIBLE);

        assertThat(identityDetail(matrix, BOB)).contains("Possible leak, not reported: " + POSSIBLE.summary()
                + ". Set a private marker for Primary on the Users tab to confirm it.");
    }

    @Test
    void aPossibleFindingMarkedNotAProblemSaysSoAndAsksForNoMarker() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("search"), BOB.id(), POSSIBLE);

        matrix.setExpectation(toolKey("search"), AccessExpectation.SHARED_BY_DESIGN);

        assertThat(identityDetail(matrix, BOB)).contains("Marked Not a problem, so this is expected: "
                + POSSIBLE.summary() + ".").doesNotContain("Possible leak").doesNotContain("private marker for");
    }

    @Test
    void aPossibleLeakOnAWriteSaysItsReplyCannotCarryTheMarkerInsteadOfAskingForOne() {
        AccessMatrix matrix = everyoneListsUpdateEmail(BOB);
        matrix.record(toolKey("update_email"), BOB.id(), AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("update_email"), BOB.id(), POSSIBLE);

        assertThat(identityDetail(matrix, BOB)).contains("Possible leak, not reported: " + POSSIBLE.summary()
                        + ". A write's reply cannot carry Primary's private marker, so Check access cannot confirm it.")
                .doesNotContain("Set a private marker");
        assertThat(describe(matrix, new AccessColumn.Item()))
                .contains("1 possible leak that a write's reply cannot confirm.");
    }

    @Test
    void aSameResultOnAWriteSuggestsNoMarker() {
        AccessMatrix matrix = everyoneListsUpdateEmail(BOB);
        matrix.record(toolKey("update_email"), BOB.id(), AccessOutcome.SAME_RESULT);

        assertThat(identityDetail(matrix, BOB)).doesNotContain("private marker");
    }

    @Test
    void aSameResultWithoutAnOwnerMarkerSuggestsSettingOne() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SAME_RESULT);

        assertThat(identityDetail(matrix, BOB))
                .contains("Set a private marker for Primary on the Users tab to detect data leaks.");
    }

    @Test
    void aSameResultWithAnOwnerMarkerNeedsNoHint() {
        Principal marked = markedPrimary();
        AccessMatrix matrix = new AccessFixtures().withPrimary(marked).compare(BOB)
                .lists(marked, List.of(readOnlyTool("search")), List.of())
                .lists(BOB, List.of(readOnlyTool("search")), List.of()).matrix();
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SAME_RESULT);

        assertThat(identityDetail(matrix, BOB)).doesNotContain("private marker");
    }

    @Test
    void anIdentityWithTheOwnersCredentialsIsShownAsNotCompared() {
        Principal sameAccount = new Principal("user", "User", PrincipalRole.PEER, ALICE.credentialHeaders(),
                Optional.empty(), Map.of());
        AccessMatrix matrix = everyoneListsSearch(sameAccount);

        assertThat(identityDetail(matrix, sameAccount)).isEqualTo("search as User: same login as Primary, so it is not "
                + "compared. Give User another account's credentials on the Users tab.");
    }

    @Test
    void anIdentityDuplicatingAnEarlierComparedIdentityNamesThatIdentity() {
        Principal bobAgain = new Principal("bob2", "Bob again", PrincipalRole.PEER, BOB.credentialHeaders(),
                Optional.empty(), Map.of());
        AccessMatrix matrix = new AccessFixtures().compare(BOB, bobAgain)
                .lists(ALICE, List.of(readOnlyTool("search")), List.of())
                .lists(BOB, List.of(readOnlyTool("search")), List.of())
                .lists(bobAgain, List.of(readOnlyTool("search")), List.of()).matrix();

        assertThat(identityDetail(matrix, bobAgain)).contains("same login as " + BOB.name() + ", so it is not compared");
    }

    @Test
    void theBaselineCellSaysEveryOtherColumnIsComparedWithIt() {
        assertThat(identityDetail(everyoneListsSearch(BOB), ALICE))
                .startsWith("search as Primary: the baseline. Every other column is compared with Primary's result.");
    }

    @Test
    void theItemSummaryCountsReportedCellsAndPossibleFindingsSeparately() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("search"), BOB.id(), OBJECT_LEVEL);
        matrix.recordFinding(toolKey("search"), BOB.id(), POSSIBLE);

        assertThat(describe(matrix, new AccessColumn.Item()))
                .startsWith("search: Issue.")
                .contains("1 cell breaks the expectation, reported in Burp's site map. "
                        + "1 possible leak to confirm with a private marker.");
    }

    @Test
    void anAllowedQuestionOnTheItemEndsItsResultWithTheQuestionMarkAlone() {
        AccessMatrix matrix = everyoneListsSearch(CAROL);
        matrix.record(toolKey("search"), CAROL.id(), AccessOutcome.SAME_RESULT);

        assertThat(describe(matrix, new AccessColumn.Result())).startsWith("search: Allowed? ");
    }

    @Test
    void aNotComparedCellNamesTheReasonInTheDetailAndTooltip() {
        AccessMatrix matrix = notCompared("Primary's own call returned isError: sql parameter cannot be empty");

        assertThat(identityDetail(matrix, BOB))
                .contains("not compared: Primary's own call returned isError: sql parameter cannot be empty.");
        assertThat(describe(matrix, new AccessColumn.Anonymous())).contains(
                "without credentials: not compared: Primary's own call returned isError: sql parameter cannot be "
                        + "empty.");
        assertThat(AccessCellView.of(row(matrix), new AccessColumn.Identity(BOB)).words())
                .startsWith("Not compared: Primary's own call returned isError: sql parameter cannot be empty");
    }

    @Test
    void theReasonOnlyAttachesToNotComparedCells() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.NOT_RUN);
        matrix.recordAnonymous(toolKey("search"), AccessOutcome.ERROR);
        matrix.recordNotCompared(toolKey("search"), "the call without credentials got no response");

        assertThat(row(matrix).cell(BOB.id()).notComparedReason()).isPresent();
        assertThat(row(matrix).anonymous().notComparedReason()).isEmpty();
    }

    @Test
    void aLaterComparisonClearsTheReason() {
        AccessMatrix matrix = notCompared("Primary's own call got no response");

        matrix.recordAnonymous(toolKey("search"), AccessOutcome.REFUSED);
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SAME_RESULT);

        assertThat(row(matrix).cell(BOB.id()).notComparedReason()).isEmpty();
    }

    @Test
    void aLowerUserGettingTheOwnersResultUnderAnInferredExpectationPointsAtTheDetailButtons() {
        AccessMatrix matrix = everyoneListsSearch(CAROL);
        matrix.record(toolKey("search"), CAROL.id(), AccessOutcome.SAME_RESULT);

        assertThat(row(matrix).inferred()).isTrue();
        assertThat(identityDetail(matrix, CAROL)).contains("Allowed? carol is lower privilege and nothing was "
                + "reported. If carol should not get it, choose Should be refused; if it is fine, choose Not a problem.");
    }

    @Test
    void anUnconfirmedForbiddenResultWithoutAnOwnerMarkerSuggestsSettingOne() {
        AccessMatrix matrix = everyoneListsSearch(CAROL);
        matrix.setExpectation(toolKey("search"), AccessExpectation.NOT_LOWER);
        matrix.record(toolKey("search"), CAROL.id(), AccessOutcome.SAME_RESULT);

        assertThat(identityDetail(matrix, CAROL)).contains("Run Check access on this item again, or set a private "
                + "marker for Primary on the Users tab to confirm it.");
    }

    @Test
    void anUnconfirmedForbiddenResultWithAnOwnerMarkerDoesNotSuggestOne() {
        Principal marked = markedPrimary();
        AccessMatrix matrix = new AccessFixtures().withPrimary(marked).compare(CAROL)
                .lists(marked, List.of(readOnlyTool("search")), List.of())
                .lists(CAROL, List.of(readOnlyTool("search")), List.of()).matrix();
        matrix.setExpectation(toolKey("search"), AccessExpectation.NOT_LOWER);
        matrix.record(toolKey("search"), CAROL.id(), AccessOutcome.SAME_RESULT);

        assertThat(identityDetail(matrix, CAROL)).contains("could not confirm it, so no issue was reported. "
                + "Run Check access on this item again to confirm it.").doesNotContain("private marker");
    }

    @Test
    void aSetExpectationOrAPeerUserIsNotQuestioned() {
        AccessMatrix peer = everyoneListsSearch(BOB);
        peer.record(toolKey("search"), BOB.id(), AccessOutcome.SAME_RESULT);
        AccessMatrix set = everyoneListsSearch(CAROL);
        set.setExpectation(toolKey("search"), AccessExpectation.ANY_SIGNED_IN);
        set.record(toolKey("search"), CAROL.id(), AccessOutcome.SAME_RESULT);

        assertThat(identityDetail(peer, BOB)).doesNotContain("Allowed?");
        assertThat(identityDetail(set, CAROL)).doesNotContain("Allowed?");
    }

    @Test
    void aReportedFakeTokenFindingIsNamedInItsDetail() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.record(toolKey("search"), Principal.FAKE_TOKEN_ID, AccessOutcome.SAME_RESULT);
        matrix.recordFinding(toolKey("search"), Principal.FAKE_TOKEN_ID,
                new AccessFinding(AccessFinding.Kind.OPERATION_LEVEL, "Operation-level: Fake token got it"));

        assertThat(describe(matrix, new AccessColumn.FakeToken()))
                .contains("Operation-level: Fake token got it. Reported in Burp's site map.")
                .doesNotContain("Scan this item");
    }

    @Test
    void anUnreportedSameResultForNoCredentialPointsToTheScanCheckAndNotAProblem() {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.recordAnonymous(toolKey("search"), AccessOutcome.SAME_RESULT);

        assertThat(describe(matrix, new AccessColumn.Anonymous())).contains("Scan this item")
                .contains("choose Not a problem if anyone may call it");
    }

    @Test
    void noSentenceMentionsTheRemovedColumnOrDoubleClicking() {
        AccessMatrix matrix = new AccessFixtures().compare(BOB, CAROL)
                .lists(ALICE, List.of(readOnlyTool("search")), List.of())
                .lists(BOB, List.of(readOnlyTool("search")), List.of())
                .lists(CAROL, List.of(readOnlyTool("search")), List.of()).matrix();
        matrix.record(toolKey("search"), CAROL.id(), AccessOutcome.SAME_RESULT);
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SIMILAR_RESULT);
        matrix.recordFinding(toolKey("search"), BOB.id(), POSSIBLE);
        matrix.recordAnonymous(toolKey("search"), AccessOutcome.SAME_RESULT);
        List<AccessColumn> columns = List.of(new AccessColumn.Result(), new AccessColumn.Item(),
                new AccessColumn.Identity(ALICE, true, List.of()), new AccessColumn.Identity(BOB),
                new AccessColumn.Identity(CAROL), new AccessColumn.Anonymous(), new AccessColumn.FakeToken());

        assertThat(columns).extracting(column -> describe(matrix, column) + AccessCellView.of(row(matrix), column).words())
                .allSatisfy(text -> assertThat(text).doesNotContainIgnoringCase("who should reach it")
                        .doesNotContainIgnoringCase("double-click"));
    }

    private static Principal markedPrimary() {
        return new Principal(Principal.PRIMARY_ID, Principal.PRIMARY_NAME, PrincipalRole.PRIMARY,
                ALICE.credentialHeaders(), Optional.of("ALICE-PRIVATE"), Map.of());
    }

    private static AccessMatrix notCompared(String reason) {
        AccessMatrix matrix = everyoneListsSearch(BOB);
        matrix.record(toolKey("search"), BOB.id(), AccessOutcome.NOT_RUN);
        matrix.recordAnonymous(toolKey("search"), AccessOutcome.NOT_RUN);
        matrix.recordNotCompared(toolKey("search"), reason);
        return matrix;
    }

    private static AccessMatrix everyoneListsUpdateEmail(Principal compared) {
        return new AccessFixtures().compare(compared)
                .lists(ALICE, List.of(AccessFixtures.tool("update_email")), List.of())
                .lists(compared, List.of(AccessFixtures.tool("update_email")), List.of()).matrix();
    }

    private static AccessMatrix everyoneListsSearch(Principal compared) {
        return new AccessFixtures().compare(compared)
                .lists(ALICE, List.of(readOnlyTool("search")), List.of())
                .lists(compared, List.of(readOnlyTool("search")), List.of()).matrix();
    }

    private static AccessRow row(AccessMatrix matrix) {
        return matrix.snapshot().rows().get(0);
    }

    private static String describe(AccessMatrix matrix, AccessColumn column) {
        AccessSnapshot snapshot = matrix.snapshot();
        AccessRow row = snapshot.rows().get(0);
        return AccessDetailText.describe(row, snapshot.result(row), column);
    }

    private static String identityDetail(AccessMatrix matrix, Principal principal) {
        return describe(matrix, new AccessColumn.Identity(principal));
    }
}
