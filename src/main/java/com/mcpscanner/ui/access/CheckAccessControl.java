package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessRow;
import com.mcpscanner.access.AccessRun;
import com.mcpscanner.access.AccessRunListener;
import com.mcpscanner.access.AccessRunSummary;
import com.mcpscanner.access.AccessSnapshot;
import com.mcpscanner.access.CheckAccessRunner;
import com.mcpscanner.access.WriteReplayApproval;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.crossidentity.SyntheticLabel;
import com.mcpscanner.ui.widgets.Edt;
import com.mcpscanner.ui.widgets.PrimaryActionButton;

import com.mcpscanner.ui.widgets.Tooltips;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;

final class CheckAccessControl {

    static final String LABEL = "Check access";

    private final CheckAccessRunner runner;
    private final WriteReplayApproval approval;
    private final PrimaryActionButton button = new PrimaryActionButton(LABEL);
    private final AccessTicks ticks;
    private String scope = "";
    private final NoComparisonHint noComparisonHint;
    private Optional<AccessRun> current = Optional.empty();
    private AccessSnapshot snapshot = new AccessSnapshot(false, List.of(), List.of());
    private Optional<String> blocker = Optional.empty();
    private LaunchGate launchGate = LaunchGate.DIRECT;
    private Runnable idle = () -> { };

    CheckAccessControl(CheckAccessRunner runner, WriteReplayApproval approval, Supplier<OtherUsers> otherUsers,
                       AccessTicks ticks) {
        this.runner = runner;
        this.ticks = ticks;
        ticks.addListener(() -> show(snapshot));
        this.approval = approval;
        this.noComparisonHint = new NoComparisonHint(otherUsers);
        button.addActionListener(event -> startOrCancel());
    }

    PrimaryActionButton button() {
        return button;
    }

    String scope() {
        return scope;
    }

    AccessTicks ticks() {
        return ticks;
    }

    NoComparisonHint noComparisonHint() {
        return noComparisonHint;
    }

    void onIdle(Runnable listener) {
        idle = listener;
    }

    void gateLaunches(LaunchGate gate) {
        launchGate = gate;
    }

    boolean running() {
        return current.isPresent();
    }

    Optional<String> blocker() {
        return running() ? Optional.of("A check is already running") : blocker;
    }

    void show(AccessSnapshot next) {
        snapshot = next;
        List<AccessRow> ticked = ticks.tickedOf(next.rows());
        blocker = CheckAccessReadiness.blocker(next, ticked);
        showScope(ticked.size());
        if (!running()) {
            showIdle();
        }
    }

    void start(List<AccessRow> rows) {
        if (blocker().isPresent()) {
            return;
        }
        current = runner.start(rows, ticks::ticked, approval, new ButtonProgress());
        current.ifPresent(run -> showProgress(0, rows.size()));
    }

    void cancel() {
        current.ifPresent(AccessRun::cancel);
    }

    private void startOrCancel() {
        if (running()) {
            cancel();
        } else {
            launchGate.run(() -> start(ticks.tickedOf(snapshot.rows())));
        }
    }

    private void showScope(int ticked) {
        List<Principal> compared = snapshot.comparedIdentities();
        int total = snapshot.rows().size();
        scope = snapshot.baseline().filter(principal -> !compared.isEmpty())
                .map(principal -> CheckAccessScope.describe(ticked, total, principal, compared)).orElse("");
        noComparisonHint.show(snapshot);
    }

    private void showIdle() {
        button.setText(LABEL);
        button.setPrimary(true);
        button.setEnabled(blocker.isEmpty());
        Tooltips.set(button, blocker.orElse(scope.isEmpty() ? "Replay each item as every compared user, "
                + SyntheticLabel.ALWAYS_COMPARED + ", and compare" : "Replays " + scope));
    }

    private void showProgress(int done, int total) {
        button.setText("Cancel check (" + done + "/" + total + ")");
        button.setPrimary(false);
        button.setEnabled(true);
        Tooltips.set(button, "Stop after the items being checked");
    }

    private final class ButtonProgress implements AccessRunListener {
        @Override
        public void progress(int done, int total) {
            Edt.run(() -> {
                if (running()) {
                    showProgress(done, total);
                }
            });
        }

        @Override
        public void finished(AccessRunSummary summary) {
            Edt.run(() -> {
                current = Optional.empty();
                showIdle();
                idle.run();
            });
        }
    }
}
