package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessFilter;
import com.mcpscanner.access.AccessFixtures;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.checks.api.AccessFinding;
import com.mcpscanner.checks.api.AccessOutcome;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.mcp.ScannerSentinels;
import com.mcpscanner.testutil.MontoyaTestFactory;
import com.mcpscanner.ui.widgets.Contrast;
import com.mcpscanner.ui.widgets.Tooltips;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import javax.swing.JTable;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.IntStream;

import static com.mcpscanner.access.AccessFixtures.ALICE;
import static com.mcpscanner.access.AccessFixtures.BOB;
import static com.mcpscanner.access.AccessFixtures.CAROL;
import static com.mcpscanner.access.AccessFixtures.readOnlyTool;
import static com.mcpscanner.access.AccessFixtures.resource;
import static com.mcpscanner.access.AccessFixtures.tool;
import static com.mcpscanner.access.AccessFixtures.toolKey;
import static com.mcpscanner.ui.access.AccessPanelFixture.onEdt;
import static com.mcpscanner.ui.access.AccessPanelFixture.run;
import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

class AccessPanelTest {

    private static final int TICK = 0;
    private static final int RESULT = 1;
    private static final int ITEM = 2;
    private static final int BASELINE = 3;
    private static final int CAROL_COLUMN = 5;
    private static final int NO_CREDENTIAL = 6;
    private static final String NOTES = "notes://alice/private.md";

    private AccessPanelFixture fixture;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
        fixture = new AccessPanelFixture(new AccessFixtures().compare(BOB, CAROL)
                .lists(ALICE, List.of(readOnlyTool("search"), tool("delete_project"), readOnlyTool("list_users")),
                        List.of(resource(NOTES)))
                .lists(BOB, List.of(readOnlyTool("search"), tool("delete_project")), List.of())
                .lists(CAROL, List.of(readOnlyTool("search")), List.of()));
    }

    @AfterEach
    void tearDown() {
        fixture.close();
    }

    @Test
    void withoutAnyOtherUserTheMatrixComparesThePrimaryUserWithNoCredentialAndAFakeToken() throws Exception {
        fixture = new AccessPanelFixture(new AccessFixtures().lists(ALICE, List.of(readOnlyTool("search")), List.of()))
                .otherUsers(OtherUsers.NONE);

        assertThat(columnNames(fixture.panel().matrixView().tables()))
                .containsExactly("Check", "Result", "Item", "Primary · baseline", "No credential", "Fake token", "");
        assertThat(onEdt(() -> checkButton().isEnabled())).isTrue();
    }

    @Test
    void withoutAnyOtherUserTheHintOffersToAddOne() throws Exception {
        fixture = new AccessPanelFixture(new AccessFixtures().lists(ALICE, List.of(readOnlyTool("search")), List.of()))
                .otherUsers(OtherUsers.NONE);
        NoComparisonHint hint = toolbar().noComparisonHint();
        AtomicInteger peers = new AtomicInteger();
        AtomicInteger lowers = new AtomicInteger();
        AtomicInteger opened = new AtomicInteger();

        assertThat(onEdt(hint::isVisible)).isTrue();
        assertThat(onEdt(hint::text)).isEqualTo("Add users in Users to also compare other signed-in users");
        assertThat(onEdt(() -> hint.addPeerButton().isVisible() && hint.addLowerButton().isVisible())).isTrue();
        assertThat(onEdt(() -> hint.addPeerButton().isEnabled())).isFalse();
        run(() -> fixture.panel().setIdentityShortcuts(new IdentityShortcuts() {
            public void addPeer() { peers.incrementAndGet(); }
            public void addLowerPrivilegeUser() { lowers.incrementAndGet(); }
            public void openIdentities() { opened.incrementAndGet(); }
        }));
        run(() -> {
            hint.addPeerButton().doClick();
            hint.addLowerButton().doClick();
            hint.identitiesLink().activate();
        });

        assertThat(List.of(peers.get(), lowers.get(), opened.get())).containsExactly(1, 1, 1);
        assertThat(List.of(hint.addPeerButton().getText(), hint.addLowerButton().getText()))
                .containsExactly("Add peer…", "Add lower-privilege user…");
    }

    @Test
    void theHintAsksToTickCompareOnceAnotherUserIsAdded() throws Exception {
        fixture = new AccessPanelFixture(new AccessFixtures().lists(ALICE, List.of(readOnlyTool("search")), List.of()))
                .otherUsers(OtherUsers.NONE);
        AccessPanel panel = fixture.panel();

        fixture.otherUsers(new OtherUsers(1, List.of()));
        run(panel::refresh);

        NoComparisonHint hint = toolbar().noComparisonHint();
        assertThat(onEdt(hint::text)).isEqualTo(NoComparisonHint.sentence());
        assertThat(onEdt(() -> hint.addPeerButton().isVisible() || hint.addLowerButton().isVisible())).isFalse();
    }

    @Test
    void theHintNamesTickedUsersThatStillNeedACredential() throws Exception {
        fixture = new AccessPanelFixture(new AccessFixtures().lists(ALICE, List.of(readOnlyTool("search")), List.of()))
                .otherUsers(new OtherUsers(2, List.of("bob", "carol")));
        NoComparisonHint hint = toolbar().noComparisonHint();

        assertThat(onEdt(hint::isVisible)).isTrue();
        assertThat(onEdt(hint::text)).isEqualTo("bob and carol need a credential in Users to be compared");
        assertThat(onEdt(() -> hint.addPeerButton().isVisible() || hint.addLowerButton().isVisible())).isFalse();
    }

    @Test
    void theHintNamesTheOneTickedUserThatStillNeedsACredential() throws Exception {
        fixture = new AccessPanelFixture(new AccessFixtures().lists(ALICE, List.of(readOnlyTool("search")), List.of()))
                .otherUsers(new OtherUsers(2, List.of("bob")));

        assertThat(onEdt(toolbar().noComparisonHint()::text))
                .isEqualTo("bob needs a credential in Users to be compared");
    }

    @Test
    void beforeAnyCheckTheMatrixShowsEveryItemAsNotChecked() throws Exception {
        AccessMatrixView view = fixture.panel().matrixView();
        MatrixTables table = view.tables();
        int listUsers = row(table, "list_users");

        assertThat(columnNames(table)).containsExactly("Check", "Result", "Item", "Primary · baseline", "bob",
                "carol · lower", "No credential", "Fake token", "");
        assertThat(text(table, listUsers, RESULT)).isEqualTo("Not checked");
        assertThat(text(table, listUsers, ITEM)).isEqualTo("tool  list_users");
        assertThat(symbol(table, listUsers, CAROL_COLUMN)).isEqualTo(CellSymbol.DASH);
        assertThat(tooltip(table, listUsers, CAROL_COLUMN)).isEqualTo(Tooltips.text("Not checked · not in its own list"));
        assertThat(tooltip(table, listUsers, BASELINE)).isEqualTo(Tooltips.text("Baseline · in its own list"));
        assertThat(onEdt(() -> view.counts().texts())).containsExactly("4 items", "4 not checked");
        assertThat(onEdt(() -> view.counts().filter())).isEqualTo(AccessFilter.ALL);
        assertThat(onEdt(() -> view.symbolKey().sameText())).isEqualTo("Same result as Primary");
        assertThat(onEdt(() -> view.detail().isVisible())).isFalse();
        assertThat(checkButtonText()).isEqualTo("Check access");
        assertThat(fixture.panel().title()).isEqualTo("Access");
    }

    @Test
    void checkAccessIsDisabledWithAReasonWhenNotConnected() throws Exception {
        fixture = new AccessPanelFixture(new AccessFixtures().compare(BOB));

        AccessMatrixView view = fixture.panel().matrixView();
        assertThat(onEdt(() -> checkButton().isEnabled())).isFalse();
        assertThat(onEdt(() -> checkButton().getToolTipText())).isEqualTo(Tooltips.text("Connect to an MCP server first"));
        assertThat(onEdt(() -> view.counts().texts())).containsExactly(AccessCountsText.DISCONNECTED);
        assertThat(onEdt(() -> view.toolbar().refreshButton().isEnabled())).isFalse();
    }

    @Test
    void checkAccessDescribesItsScopeInItsTooltip() throws Exception {
        Principal alice = new Principal(Principal.PRIMARY_ID, "alice", ALICE.role(), ALICE.credentialHeaders(),
                Optional.empty(), java.util.Map.of());
        fixture = new AccessPanelFixture(new AccessFixtures().withPrimary(alice).compare(BOB)
                .lists(alice, List.of(readOnlyTool("search"), readOnlyTool("list_users")), List.of())
                .lists(BOB, List.of(readOnlyTool("search")), List.of()));

        assertThat(checkButtonText()).isEqualTo("Check access");
        assertThat(onEdt(() -> checkButton().getToolTipText()))
                .isEqualTo(Tooltips.text("Replays 2 items · alice vs bob + No credential + Fake token"));
        assertThat(onEdt(() -> toolbar().noComparisonHint().isVisible())).isFalse();
    }

    @Test
    void withNobodyComparedCheckAccessIsEnabledAndTheHintSuggestsComparingSignedInUsers() throws Exception {
        fixture = new AccessPanelFixture(new AccessFixtures().lists(ALICE, List.of(readOnlyTool("search")), List.of()));
        AtomicInteger opened = new AtomicInteger();
        run(() -> fixture.panel().setIdentityShortcuts(new IdentityShortcuts() {
            public void addPeer() { }
            public void addLowerPrivilegeUser() { }
            public void openIdentities() { opened.incrementAndGet(); }
        }));

        assertThat(onEdt(() -> checkButton().isEnabled())).isTrue();
        assertThat(onEdt(() -> checkButton().getToolTipText())).isNotEqualTo(Tooltips.text(NoComparisonHint.sentence()));
        assertThat(NoComparisonHint.sentence())
                .isEqualTo("Tick users in Compare with, or in Users, to compare signed-in users too");
        NoComparisonHint hint = toolbar().noComparisonHint();
        assertThat(onEdt(hint::isVisible)).isTrue();
        assertThat(onEdt(hint::text)).isEqualTo(NoComparisonHint.sentence());
        assertThat(onEdt(() -> hint.addPeerButton().isVisible())).isFalse();
        run(() -> hint.identitiesLink().activate());
        assertThat(opened).hasValue(1);
    }

    @Test
    void withNobodyComparedStartingACheckReplaysEachItemWithoutAndWithAFakeCredential() throws Exception {
        fixture = new AccessPanelFixture(new AccessFixtures().lists(ALICE, List.of(readOnlyTool("search")), List.of()));
        CheckAccessControl control = controlFor();
        run(() -> control.show(fixture.matrix.snapshot()));

        assertThat(control.blocker()).isEmpty();
        run(() -> control.start(fixture.matrix.snapshot().rows()));

        await().atMost(java.time.Duration.ofSeconds(5)).until(() -> fixture.check.compared().size() == 1);
    }

    @Test
    void anIssueIsTintedReadablyAndCountedInTheTitle() throws Exception {
        AccessPanel panel = fixture.panel();
        AtomicInteger titleChanges = new AtomicInteger();
        run(() -> panel.onTitleChange(titleChanges::incrementAndGet));

        reportIssue("delete_project", CAROL);
        fixture.matrix.recordAnonymous(toolKey("delete_project"), AccessOutcome.REFUSED);
        run(() -> { });

        MatrixTables table = panel.matrixView().tables();
        int deleteProject = row(table, "delete_project");
        assertThat(text(table, deleteProject, RESULT)).isEqualTo("Issue");
        assertThat(symbol(table, deleteProject, CAROL_COLUMN)).isEqualTo(CellSymbol.FULL);
        assertThat(symbol(table, deleteProject, NO_CREDENTIAL)).isEqualTo(CellSymbol.EMPTY);
        assertThat(panel.title()).isEqualTo("Access (1 issue)");
        assertThat(titleChanges).hasValue(1);
        Component issue = onEdt(() -> rendered(table, deleteProject, CAROL_COLUMN));
        assertThat(issue.getBackground()).isNotEqualTo(table.scrolling().getBackground());
        assertThat(Contrast.ratio(issue.getForeground(), issue.getBackground())).isGreaterThanOrEqualTo(4.5);
    }

    @Test
    void theTabTitleCountsTheIssueRows() throws Exception {
        AccessPanel panel = fixture.panel();

        reportIssue("delete_project", CAROL);
        reportIssue("list_users", BOB);
        reportIssue("list_users", CAROL);
        run(() -> { });

        assertThat(panel.title()).isEqualTo("Access (2 issues)");
        assertThat(onEdt(() -> panel.matrixView().counts().texts())).contains("2 issues");
    }

    @Test
    void problemRowsComeFirst() throws Exception {
        AccessMatrixView view = fixture.panel().matrixView();

        reportIssue("list_users", BOB);
        fixture.matrix.record(toolKey("search"), CAROL.id(), AccessOutcome.SAME_RESULT);
        run(() -> { });

        assertThat(itemNames(view.tables())).containsExactly("list_users", "search", "delete_project", NOTES);
        assertThat(text(view.tables(), 1, RESULT)).isEqualTo("Allowed?");
    }

    @Test
    void theShowFilterKeepsProblemsOrRowsNotChecked() throws Exception {
        AccessMatrixView view = fixture.panel().matrixView();
        reportIssue("list_users", BOB);
        fixture.matrix.record(toolKey("search"), CAROL.id(), AccessOutcome.SAME_RESULT);
        run(() -> { });

        run(() -> view.counts().filterCombo().setSelectedItem(AccessFilter.PROBLEMS));
        assertThat(itemNames(view.tables())).containsExactly("list_users", "search");

        run(() -> view.counts().filterCombo().setSelectedItem(AccessFilter.NOT_CHECKED));
        assertThat(itemNames(view.tables())).containsExactly("delete_project", NOTES);
    }

    @Test
    void manyOutcomesInOneTurnRefreshThePanelOnce() throws Exception {
        fixture.panel();
        int before = fixture.panelRefreshes.get();

        run(() -> IntStream.range(0, 20).forEach(index ->
                fixture.matrix.record(toolKey("search"), BOB.id(), AccessOutcome.SAME_RESULT)));
        run(() -> { });

        assertThat(fixture.panelRefreshes.get() - before).isEqualTo(1);
    }

    @Test
    void selectingAnAllowedCellExplainsItAndOffersEveryButton() throws Exception {
        CellDetailPane detail = carolSearchSelected();

        assertThat(onEdt(detail::isVisible)).isTrue();
        assertThat(onEdt(detail::sentence)).startsWith("search as carol: same result as Primary.")
                .contains("choose Should be refused");
        assertThat(onEdt(() -> List.of(detail.notAProblemButton().isVisible(), detail.refuseButton().isVisible(),
                detail.sendPairButton().isVisible()))).containsExactly(true, true, true);
    }

    @Test
    void notAProblemMarksTheItemSharedByDesign() throws Exception {
        CellDetailPane detail = carolSearchSelected();

        run(() -> detail.notAProblemButton().doClick());

        assertThat(fixture.fixtures.expectations().stored(toolKey("search")))
                .contains(AccessExpectation.SHARED_BY_DESIGN);
    }

    @Test
    void shouldBeRefusedForbidsTheLowerUser() throws Exception {
        CellDetailPane detail = carolSearchSelected();

        run(() -> detail.refuseButton().doClick());
        run(() -> { });

        assertThat(fixture.fixtures.expectations().stored(toolKey("search"))).contains(AccessExpectation.NOT_LOWER);
        assertThat(onEdt(() -> detail.refuseButton().isVisible())).isFalse();
    }

    @Test
    void aRefusalTheExpectationAlreadyAsksForIsNotOfferedAgain() throws Exception {
        AccessMatrixView view = fixture.panel().matrixView();
        fixture.matrix.record(toolKey("delete_project"), CAROL.id(), AccessOutcome.SAME_RESULT);
        run(() -> { });
        MatrixTables table = view.tables();

        run(() -> table.select(row(table, "delete_project"), CAROL_COLUMN));

        assertThat(onEdt(() -> view.detail().refuseButton().isVisible())).isFalse();
        assertThat(onEdt(() -> view.detail().notAProblemButton().isVisible())).isTrue();
        assertThat(onEdt(() -> view.detail().sentence())).doesNotContain(AccessDetailText.SHOULD_BE_REFUSED)
                .doesNotContain("site map");
    }

    @Test
    void sendPairFromTheDetailSendsTheBaselineAndTheSelectedUser() throws Exception {
        CellDetailPane detail = carolSearchSelected();

        run(() -> detail.sendPairButton().doClick());

        await().until(() -> fixture.repeaterTitles.size() == 2);
        assertThat(fixture.repeaterTitles).containsExactly("search as Primary", "search as carol");
    }

    @Test
    void theComparisonControlSitsRightAfterTheBaselineAndIsDisabledWhileACheckRuns() throws Exception {
        AccessToolbar toolbar = toolbar();
        JButton compareWith = onEdt(() -> new JButton("Compare with bob ▾"));

        run(() -> fixture.panel().setComparisonControl(compareWith));
        List<Component> bar = onEdt(() -> List.of(toolbar.getComponents()));
        run(() -> toolbar.show(fixture.matrix.snapshot(), true));
        boolean enabledWhileRunning = onEdt(compareWith::isEnabled);
        run(() -> toolbar.show(fixture.matrix.snapshot(), false));

        assertThat(bar.indexOf(compareWith)).isEqualTo(bar.indexOf(toolbar.baselineSelector()) + 1);
        assertThat(enabledWhileRunning).isFalse();
        assertThat(onEdt(compareWith::isEnabled)).isTrue();
    }

    @Test
    void reListIsDisabledWithAReasonWhileACheckRunsAndEnabledAfter() throws Exception {
        AccessToolbar toolbar = toolbar();

        run(() -> toolbar.show(fixture.matrix.snapshot(), true));
        boolean enabledWhileRunning = onEdt(() -> toolbar.refreshButton().isEnabled());
        String tooltipWhileRunning = onEdt(() -> toolbar.refreshButton().getToolTipText());
        run(() -> toolbar.show(fixture.matrix.snapshot(), false));

        assertThat(enabledWhileRunning).isFalse();
        assertThat(tooltipWhileRunning).isEqualTo(Tooltips.text(AccessToolbar.RELIST_WHILE_RUNNING));
        assertThat(onEdt(() -> toolbar.refreshButton().isEnabled())).isTrue();
        assertThat(onEdt(() -> toolbar.refreshButton().getToolTipText())).isEqualTo(Tooltips.text(AccessToolbar.RELIST_TOOLTIP));
    }

    @Test
    void choosingAnotherBaselineClearsResultsAndPutsThatUserFirst() throws Exception {
        AccessMatrixView view = fixture.panel().matrixView();
        fixture.matrix.record(toolKey("search"), CAROL.id(), AccessOutcome.SAME_RESULT);
        run(() -> { });

        run(() -> view.toolbar().baselineSelector().setSelectedItem(BaselineSelector.Choice.of(BOB)));
        run(() -> { });

        assertThat(fixture.matrix.snapshot().checked()).isFalse();
        assertThat(columnNames(view.tables())).containsExactly("Check", "Result", "Item", "bob · baseline", "Primary",
                "carol · lower", "No credential", "Fake token", "");
        assertThat(onEdt(() -> view.symbolKey().sameText())).isEqualTo("Same result as bob");
    }

    @Test
    void usersWhoCouldNotSignInAreNamedInABannerAndTheirColumn() throws Exception {
        AccessPanel panel = fixture.panel();
        SignInFailure failure = new SignInFailure(CAROL.id(), CAROL.name(), "token expired");

        run(() -> panel.setSignInFailures(new SignInFailures() {
            public List<SignInFailure> current() { return List.of(failure); }
            public void addListener(Runnable listener) { }
            public void removeListener(Runnable listener) { }
        }));
        run(() -> { });

        SignInBanner banner = panel.matrixView().signInBanner();
        assertThat(onEdt(banner::isVisible)).isTrue();
        assertThat(onEdt(banner::message)).isEqualTo(SignInBannerText.of(List.of(failure)).orElseThrow());
        assertThat(columnNames(panel.matrixView().tables())).contains("carol · lower · could not sign in");
    }

    @Test
    void everyRowStartsTickedExceptAToolThatMayWrite() throws Exception {
        MatrixTables tables = fixture.panel().matrixView().tables();

        assertThat(ticked(tables, "search")).isTrue();
        assertThat(ticked(tables, "list_users")).isTrue();
        assertThat(ticked(tables, NOTES)).isTrue();
        assertThat(ticked(tables, "delete_project")).isFalse();
    }

    @Test
    void anUntickedWriteToolRaisesNoConfirmationAndIsNotSent() throws Exception {
        fixture.panel();

        run(() -> checkButton().doClick());

        await().until(() -> fixture.check.compared().size() == 3);
        await().until(() -> onEdt(this::checkButtonText).startsWith("Check access"));
        assertThat(fixture.approvals).isEmpty();
        assertThat(comparedBodies()).noneMatch(body -> body.contains("delete_project"));
    }

    @Test
    void aTickedWriteToolIsConfirmedAloneAndChecked() throws Exception {
        MatrixTables tables = fixture.panel().matrixView().tables();
        tick(tables, "delete_project", true);

        run(() -> checkButton().doClick());

        await().until(() -> fixture.check.compared().size() == 4);
        assertThat(fixture.approvals).singleElement()
                .satisfies(tools -> assertThat(tools).extracting(tool -> tool.name()).containsExactly("delete_project"));
        await().until(() -> onEdt(this::checkButtonText).startsWith("Check access"));
    }

    @Test
    void untickedRowsAreNotChecked() throws Exception {
        MatrixTables tables = fixture.panel().matrixView().tables();
        tick(tables, "search", false);

        run(() -> checkButton().doClick());

        await().until(() -> onEdt(this::checkButtonText).startsWith("Check access"));
        assertThat(comparedBodies()).hasSize(2).noneMatch(body -> body.contains("\"search\""));
    }

    @Test
    void ticksSurviveARefreshOfTheMatrix() throws Exception {
        AccessPanel panel = fixture.panel();
        MatrixTables tables = panel.matrixView().tables();
        tick(tables, "search", false);
        tick(tables, "delete_project", true);

        run(panel::refresh);

        assertThat(ticked(tables, "search")).isFalse();
        assertThat(ticked(tables, "delete_project")).isTrue();
    }

    @Test
    void theTooltipCountsTickedItems() throws Exception {
        MatrixTables tables = fixture.panel().matrixView().tables();

        assertThat(onEdt(() -> checkButton().getToolTipText()))
                .isEqualTo(Tooltips.text("Replays 3 of 4 items · Primary vs bob, carol + No credential + Fake token"));
        tick(tables, "delete_project", true);
        assertThat(onEdt(() -> checkButton().getToolTipText()))
                .isEqualTo(Tooltips.text("Replays 4 items · Primary vs bob, carol + No credential + Fake token"));
    }

    @Test
    void withNothingTickedCheckAccessIsDisabledAndSaysWhy() throws Exception {
        MatrixTables tables = fixture.panel().matrixView().tables();

        for (String item : List.of("search", "list_users", NOTES)) {
            tick(tables, item, false);
        }

        assertThat(onEdt(() -> checkButton().isEnabled())).isFalse();
        assertThat(onEdt(() -> checkButton().getToolTipText())).isEqualTo(Tooltips.text("Tick the items to check"));
    }

    @Test
    void checkThisItemOnAnUntickedWriteToolChecksItAfterConfirming() throws Exception {
        AccessPanel panel = fixture.panel();
        AccessRow deleteProject = fixture.matrix.row(toolKey("delete_project")).orElseThrow();
        AccessRowMenu menu = new AccessRowMenu(fixture.matrix, new PairSender(fixture.requests, fixture::repeater,
                message -> { }, Runnable::run), panel.matrixView().checkAccess());

        JPopupMenu popup = onEdt(() -> menu.menuFor(fixture.matrix.snapshot(), deleteProject, Optional.of(BOB)));
        run(() -> items(popup).get(items(popup).size() - 1).doClick());

        await().until(() -> fixture.check.compared().size() == 1);
        assertThat(fixture.approvals).singleElement()
                .satisfies(tools -> assertThat(tools).extracting(tool -> tool.name()).containsExactly("delete_project"));
    }

    @Test
    void checkAccessCoversTickedItemsTheShowFilterHides() throws Exception {
        AccessMatrixView view = fixture.panel().matrixView();
        run(() -> view.counts().filterCombo().setSelectedItem(AccessFilter.PROBLEMS));
        assertThat(itemNames(view.tables())).isEmpty();

        run(() -> checkButton().doClick());

        await().until(() -> fixture.check.compared().size() == 3);
    }

    @Test
    void refreshAsAllIdentitiesRediscoversListings() throws Exception {
        JButton refresh = fixture.panel().matrixView().toolbar().refreshButton();

        assertThat(refresh.getText()).isEqualTo(AccessToolbar.RELIST);
        run(refresh::doClick);

        assertThat(fixture.refreshes).hasValue(1);
    }

    @Test
    void rowMenuMarksNotAProblemSendsThePairToRepeaterAndChecksOneItem() throws Exception {
        AccessRowMenu menu = rowMenu();
        AccessRow listUsers = fixture.matrix.row(toolKey("list_users")).orElseThrow();

        JPopupMenu popup = onEdt(() -> menu.menuFor(fixture.matrix.snapshot(), listUsers, Optional.of(BOB)));
        List<String> labels = items(popup).stream().map(JMenuItem::getText).toList();
        assertThat(labels).containsExactly("Not a problem", "Send Primary / bob pair to Repeater", "Check this item");

        run(() -> items(popup).get(1).doClick());
        assertThat(fixture.repeaterTitles).containsExactly("list_users as Primary", "list_users as bob");
        assertThat(fixture.repeaterRequests.get(1).headerValue(ScannerSentinels.IDENTITY_HEADER)).isEqualTo("bob");
        assertThat(fixture.repeaterRequests.get(1).headerValue("Authorization")).isEqualTo("Bearer bob-token");

        run(() -> items(popup).get(0).doClick());
        assertThat(fixture.matrix.expectationFor(toolKey("list_users"))).isEqualTo(AccessExpectation.SHARED_BY_DESIGN);

        run(() -> items(popup).get(2).doClick());
        await().until(() -> fixture.check.compared().size() == 1);
    }

    @Test
    void rowMenuOnTheItemColumnOffersAPairForEveryOtherIdentity() throws Exception {
        AccessRow search = fixture.matrix.row(toolKey("search")).orElseThrow();

        JPopupMenu popup = onEdt(() -> rowMenu().menuFor(fixture.matrix.snapshot(), search, Optional.<Principal>empty()));

        assertThat(items(popup)).extracting(JMenuItem::getText).contains("Send Primary / bob pair to Repeater",
                "Send Primary / carol pair to Repeater");
    }

    private CellDetailPane carolSearchSelected() throws Exception {
        AccessMatrixView view = fixture.panel().matrixView();
        fixture.matrix.record(toolKey("search"), CAROL.id(), AccessOutcome.SAME_RESULT);
        run(() -> { });
        MatrixTables table = view.tables();
        run(() -> table.select(row(table, "search"), CAROL_COLUMN));
        return view.detail();
    }

    private void reportIssue(String tool, Principal principal) {
        fixture.matrix.record(toolKey(tool), principal.id(), AccessOutcome.SAME_RESULT);
        fixture.matrix.recordFinding(toolKey(tool), principal.id(),
                new AccessFinding(AccessFinding.Kind.OPERATION_LEVEL, "Operation-level: test"));
    }

    private List<String> comparedBodies() {
        return fixture.check.compared().stream().map(request -> request.bodyToString()).toList();
    }

    private static boolean ticked(MatrixTables tables, String name) throws Exception {
        int row = row(tables, name);
        return onEdt(() -> (Boolean) tables.frozen().getModel().getValueAt(row, TICK));
    }

    private static void tick(MatrixTables tables, String name, boolean ticked) throws Exception {
        int row = row(tables, name);
        run(() -> tables.frozen().getModel().setValueAt(ticked, row, TICK));
    }

    private AccessRowMenu rowMenu() {
        PairSender pairs = new PairSender(fixture.requests, fixture::repeater, message -> { }, Runnable::run);
        return new AccessRowMenu(fixture.matrix, pairs, controlFor());
    }

    private CheckAccessControl controlFor() {
        return new CheckAccessControl(fixture.services().runner(), tools -> true, () -> new OtherUsers(1, List.of()),
                new AccessTicks());
    }

    private JButton checkButton() throws Exception {
        return fixture.panel().matrixView().toolbar().checkButton();
    }

    private AccessToolbar toolbar() throws Exception {
        return fixture.panel().matrixView().toolbar();
    }

    private String checkButtonText() throws Exception {
        return onEdt(() -> checkButton().getText());
    }

    private static List<JMenuItem> items(JPopupMenu popup) {
        List<JMenuItem> items = new ArrayList<>();
        for (Component component : popup.getComponents()) {
            if (component instanceof JMenuItem item) {
                items.add(item);
            }
        }
        return items;
    }

    private static List<String> columnNames(MatrixTables tables) throws Exception {
        return onEdt(() -> tables.both().stream().flatMap(table -> IntStream.range(0, table.getColumnCount())
                .mapToObj(table::getColumnName)).toList());
    }

    private static List<String> itemNames(MatrixTables tables) throws Exception {
        JTable table = tables.scrolling();
        return onEdt(() -> IntStream.range(0, table.getRowCount())
                .mapToObj(index -> ((AccessRow) table.getValueAt(index, 0)).item().key().name()).toList());
    }

    private static int row(MatrixTables tables, String name) throws Exception {
        return itemNames(tables).indexOf(name);
    }

    private static String text(MatrixTables tables, int row, int column) throws Exception {
        return onEdt(() -> ((JLabel) rendered(tables, row, column)).getText());
    }

    private static CellSymbol symbol(MatrixTables tables, int row, int column) throws Exception {
        return onEdt(() -> ((CellSymbolIcon) ((JLabel) rendered(tables, row, column)).getIcon()).symbol());
    }

    private static String tooltip(MatrixTables tables, int row, int column) throws Exception {
        return onEdt(() -> ((JLabel) rendered(tables, row, column)).getToolTipText());
    }

    private static Component rendered(MatrixTables tables, int row, int column) {
        JTable table = tables.tableFor(column);
        int view = table.convertColumnIndexToView(column);
        return table.prepareRenderer(table.getCellRenderer(row, view), row, view);
    }
}
