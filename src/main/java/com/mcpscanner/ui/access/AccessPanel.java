package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessSnapshot;
import com.mcpscanner.access.WriteReplayApproval;
import com.mcpscanner.access.mining.WriteCallApproval;
import com.mcpscanner.ui.sendto.SendToDestination;
import com.mcpscanner.ui.widgets.TitledPanel;

import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JTabbedPane;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Supplier;

public final class AccessPanel extends JPanel implements TitledPanel {

    static final String CHECK_ACCESS_TAB = "Check access";
    private static final String TITLE = "Access";
    private static final String COLLECT_IDS_TAB = "Collect IDs";

    private final AccessServices services;
    private final AccessTicks ticks = new AccessTicks();
    private final CheckAccessControl checkAccess;
    private final AccessMatrixView matrixView;
    private final Optional<MiningSection> mining;
    private final Optional<JTabbedPane> subTabs;
    private final AtomicBoolean refreshQueued = new AtomicBoolean();
    private final Runnable matrixChanged = this::queueRefresh;
    private SignInFailures signInFailures = SignInFailures.NONE;
    private Runnable titleChanged = () -> { };
    private String title = TITLE;

    public AccessPanel(AccessServices services, WriteReplayApproval approval,
                       Supplier<Optional<SendToDestination>> repeater, Consumer<String> errors, Executor pairSends) {
        this(services, new AccessApprovals(approval, WriteCallApproval.REFUSE), repeater, errors, pairSends);
    }

    public AccessPanel(AccessServices services, AccessApprovals approvals,
                       Supplier<Optional<SendToDestination>> repeater, Consumer<String> errors, Executor pairSends) {
        super(new BorderLayout());
        this.services = services;
        this.checkAccess = new CheckAccessControl(services.runner(), approvals.replays(),
                services.otherUsers(), ticks);
        checkAccess.onIdle(this::queueRefresh);
        PairSender pairs = new PairSender(services.requests(), repeater, errors, pairSends);
        this.matrixView = new AccessMatrixView(checkAccess,
                new AccessRowMenu(services.matrix(), pairs, checkAccess),
                new CellDetailPane(services.matrix(), pairs),
                new AccessToolbar(checkAccess, services.refreshListings(),
                        new BaselineSelector(services.matrix()::setBaseline)));
        this.mining = services.mining().map(mined -> new MiningSection(mined, approvals.miningWrites(), this,
                this::queueRefresh, new ToolChoice(ticks, this::showCheckAccess)));
        this.subTabs = mining.map(this::subTabs);
        add(subTabs.<JComponent>map(JComponent.class::cast).orElse(matrixView), BorderLayout.CENTER);
        mining.ifPresent(section -> checkAccess.gateLaunches(section.mineFirst()));
        mining.ifPresent(section -> section.onCollectedCountChange(this::queueRefresh));
        services.matrix().addListener(matrixChanged);
        refresh();
    }

    public LaunchGate mineFirst() {
        return mining.map(MiningSection::mineFirst).orElse(LaunchGate.DIRECT);
    }

    public void setIdentityShortcuts(IdentityShortcuts shortcuts) {
        checkAccess.noComparisonHint().setShortcuts(shortcuts);
        matrixView.setIdentityShortcuts(shortcuts);
    }

    public void setComparisonControl(JComponent control) {
        matrixView.toolbar().showComparison(control);
    }

    public void setSignInFailures(SignInFailures failures) {
        signInFailures.removeListener(matrixChanged);
        signInFailures = failures;
        failures.addListener(matrixChanged);
        queueRefresh();
    }

    @Override
    public void onTitleChange(Runnable listener) {
        titleChanged = listener;
    }

    @Override
    public String title() {
        return title;
    }

    public void connectedTo(String endpoint) {
        ticks.connectedTo(endpoint);
    }

    public void dispose() {
        services.matrix().removeListener(matrixChanged);
        signInFailures.removeListener(matrixChanged);
        checkAccess.cancel();
        mining.ifPresent(MiningSection::dispose);
    }

    private JTabbedPane subTabs(MiningSection section) {
        JTabbedPane tabs = new JTabbedPane();
        tabs.addTab(CHECK_ACCESS_TAB, matrixView);
        tabs.addTab(COLLECT_IDS_TAB, section.view());
        return tabs;
    }

    private void queueRefresh() {
        if (refreshQueued.compareAndSet(false, true)) {
            SwingUtilities.invokeLater(() -> {
                refreshQueued.set(false);
                refresh();
            });
        }
    }

    void refresh() {
        AccessSnapshot snapshot = services.matrix().snapshot();
        matrixView.show(snapshot, mining.map(MiningSection::usersWithoutIds).orElse(Set.of()),
                signInFailures.current());
        mining.ifPresent(MiningSection::refresh);
        subTabs.ifPresent(tabs -> tabs.setTitleAt(1, COLLECT_IDS_TAB + " (" + mining.orElseThrow().collectedCount()
                + ")"));
        updateTitle(snapshot.rowsWithIssues());
    }

    private void showCheckAccess() {
        subTabs.ifPresent(tabs -> tabs.setSelectedComponent(matrixView));
    }

    AccessTicks ticks() {
        return ticks;
    }

    AccessMatrixView matrixView() {
        return matrixView;
    }

    Optional<MiningSection> mining() {
        return mining;
    }

    Optional<JTabbedPane> subTabs() {
        return subTabs;
    }

    private void updateTitle(long issues) {
        String next = issues == 0 ? TITLE : TITLE + " (" + issues + (issues == 1 ? " issue)" : " issues)");
        if (!next.equals(title)) {
            title = next;
            titleChanged.run();
        }
    }
}
