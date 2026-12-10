package com.mcpscanner.scan;

import burp.api.montoya.scanner.audit.Audit;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Supplier;

public final class BurpAuditRun implements RunningScan {

    private static final String FINISHED_STATUS = "finished";

    private final Audit audit;
    private final Consumer<RuntimeException> refusedReads;
    private final List<Runnable> endActions = new ArrayList<>();
    private boolean ended;
    private volatile boolean refusalReported;
    private volatile ScanActivity lastActivity = ScanActivity.burpAuditWithoutIssueCount(0);

    public BurpAuditRun(Audit audit) {
        this(audit, refused -> { });
    }

    public BurpAuditRun(Audit audit, Consumer<RuntimeException> refusedReads) {
        this.audit = Objects.requireNonNull(audit);
        this.refusedReads = Objects.requireNonNull(refusedReads);
    }

    public Audit audit() {
        return audit;
    }

    @Override
    public ScanActivity activity() {
        readStatus();
        ScanActivity last = lastActivity;
        int requests = read(audit::requestCount).orElse(last.auditRequests());
        lastActivity = read(() -> audit.issues().size())
                .map(issues -> ScanActivity.burpAudit(requests, issues))
                .orElseGet(() -> last.withAuditRequests(requests));
        return lastActivity;
    }

    private void readStatus() {
        try {
            endIfBurpFinished();
        } catch (RuntimeException refused) {
            reportOnce(refused);
        }
    }

    private Optional<Integer> read(Supplier<Integer> count) {
        try {
            return Optional.of(count.get());
        } catch (RuntimeException refused) {
            reportOnce(refused);
            return Optional.empty();
        }
    }

    private void reportOnce(RuntimeException refused) {
        if (!refusalReported) {
            refusalReported = true;
            refusedReads.accept(refused);
        }
    }

    @Override
    public boolean isFinished() {
        return false;
    }

    @Override
    public boolean outlivesConnection() {
        return true;
    }

    @Override
    public void cancel() {
        audit.delete();
        end();
    }

    @Override
    public boolean pollEnded() {
        endIfBurpFinished();
        return hasEnded();
    }

    @Override
    public void stopWatching() {
        end();
    }

    private synchronized boolean hasEnded() {
        return ended;
    }

    @Override
    public synchronized void whenEnded(Runnable action) {
        if (ended) {
            action.run();
        } else {
            endActions.add(action);
        }
    }

    private void endIfBurpFinished() {
        if (FINISHED_STATUS.equalsIgnoreCase(audit.statusMessage())) {
            end();
        }
    }

    private synchronized void end() {
        if (!ended) {
            ended = true;
            endActions.forEach(Runnable::run);
            endActions.clear();
        }
    }

    @Override
    public boolean equals(Object other) {
        return other instanceof BurpAuditRun run && audit.equals(run.audit);
    }

    @Override
    public int hashCode() {
        return audit.hashCode();
    }

    @Override
    public String toString() {
        return "BurpAuditRun[audit=" + audit + "]";
    }
}
