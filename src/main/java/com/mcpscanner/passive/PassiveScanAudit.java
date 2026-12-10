package com.mcpscanner.passive;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.Audit;
import com.mcpscanner.http.ReceivedExchanges;
import com.mcpscanner.logging.McpEventLog;

import java.time.Duration;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.RejectedExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

public final class PassiveScanAudit implements ReceivedExchanges, AutoCloseable {

    public static final int DEFAULT_CAPACITY = 20_000;
    public static final long DEFAULT_BACKLOG_BYTES = 64L * 1024 * 1024;
    public static final long DEFAULT_EXCHANGE_BYTES = 256L * 1024;

    static final String BURP_REFUSED_ERROR = "Burp refused a received exchange for passive scanning: ";
    static final String AUDIT_RESTARTED = "Burp's passive-scan audit refused an exchange (was its task deleted?); "
            + "started a new passive-only audit: ";

    private static final Duration CLOSE_WAIT = Duration.ofSeconds(5);

    private final BooleanSupplier enabled;
    private final RestartableAudit audit;
    private final McpEventLog eventLog;
    private final Duration closeWait;
    private final ExecutorService worker;
    private final HandOverBacklog backlog;
    private final long exchangeLimit;
    private final LeftOutExchanges leftOut;
    private final OncePerScanWarning oversized;
    private final HandedOverExchanges handedOver = new HandedOverExchanges(HandedOverExchanges.DEFAULT_CAPACITY);
    private final AtomicBoolean failureLogged = new AtomicBoolean();

    public PassiveScanAudit(BooleanSupplier enabled, Supplier<Audit> audits, McpEventLog eventLog, int capacity) {
        this(enabled, audits, eventLog, HandOverLimits.withCapacity(capacity), CLOSE_WAIT);
    }

    PassiveScanAudit(BooleanSupplier enabled, Supplier<Audit> audits, McpEventLog eventLog, int capacity,
                     Duration closeWait) {
        this(enabled, audits, eventLog, HandOverLimits.withCapacity(capacity), closeWait);
    }

    PassiveScanAudit(BooleanSupplier enabled, Supplier<Audit> audits, McpEventLog eventLog, HandOverLimits limits,
                     Duration closeWait) {
        this.enabled = Objects.requireNonNull(enabled);
        this.audit = new RestartableAudit(audits);
        this.eventLog = Objects.requireNonNull(eventLog);
        this.closeWait = Objects.requireNonNull(closeWait);
        this.worker = BoundedDaemonWorker.start("mcp-passive-scan-handoff", limits.capacity());
        this.backlog = new HandOverBacklog(limits.backlogBytes());
        this.exchangeLimit = limits.exchangeBytes();
        this.leftOut = new LeftOutExchanges(count -> leftOutWarning(count, limits.capacity(), limits.backlogBytes()));
        this.oversized = new OncePerScanWarning(oversizedWarning(limits.exchangeBytes()));
    }

    static String leftOutWarning(int leftOut, int capacity, long backlogBudget) {
        return "Burp's passive scan fell behind, so " + leftOut + (leftOut == 1 ? " received exchange was" : " received "
                + "exchanges were") + " not passively scanned: replies waiting for it are limited to " + capacity + " exchanges and " + backlogBudget
                + " bytes so that they cannot fill Burp's memory. Burp gets slower at this the more it holds: its "
                + "\"Extension driven passive audit\" task keeps every exchange handed to it until Burp closes, and Burp "
                + "keeps working through them after the scan. To speed it up, restart Burp, or turn off \"Passively scan "
                + "responses the extension receives\" in Settings.";
    }

    static String oversizedWarning(long exchangeLimit) {
        return "Exchanges larger than " + exchangeLimit + " bytes in this scan are not passively scanned: Burp keeps "
                + "every exchange handed to its passive scan in memory until it closes, so large replies would fill "
                + "Burp's memory.";
    }

    public void scanStarting() {
        oversized.rearm();
    }

    @Override
    public boolean accepting() {
        return !audit.closed() && enabled.getAsBoolean();
    }

    @Override
    public void received(HttpRequestResponse exchange) {
        if (!accepting()) {
            return;
        }
        long size = ExchangeBytes.of(exchange);
        if (size > exchangeLimit) {
            oversized();
        } else if (backlog.admit(size)) {
            queue(exchange, size);
        } else {
            leaveOut();
        }
    }

    @Override
    public long exchangeLimit() {
        return exchangeLimit;
    }

    @Override
    public void oversized() {
        warnOncePerScan(oversized);
    }

    long backlogBytes() {
        return backlog.bytes();
    }

    @Override
    public void close() {
        audit.close();
        worker.shutdownNow();
        awaitWorkerStopped();
    }

    private void queue(HttpRequestResponse exchange, long size) {
        try {
            worker.execute(() -> handOver(exchange, size));
        } catch (RejectedExecutionException full) {
            backlog.release(size);
            leaveOut();
        }
    }

    private void handOver(HttpRequestResponse exchange, long size) {
        try {
            if (handedOver.firstHandOver(exchange)) {
                addToAudit(exchange);
            }
        } finally {
            backlog.release(size);
            reportLeftOutOnceDrained();
        }
    }

    private void leaveOut() {
        leftOut.add();
        reportLeftOutOnceDrained();
    }

    private void reportLeftOutOnceDrained() {
        if (!audit.closed() && backlog.drained()) {
            leftOut.reportTo(eventLog);
        }
    }

    private void addToAudit(HttpRequestResponse exchange) {
        try {
            audit.started().ifPresent(started -> refusal(started, exchange)
                    .ifPresent(refused -> retryOnFreshAudit(started, exchange, refused)));
        } catch (RuntimeException unstartable) {
            logFirstFailure(unstartable);
        }
    }

    private void retryOnFreshAudit(Audit refusing, HttpRequestResponse exchange, RuntimeException refused) {
        audit.forget(refusing);
        audit.started().ifPresent(fresh -> {
            eventLog.warn(AUDIT_RESTARTED + refused.getMessage());
            refusal(fresh, exchange).ifPresent(this::logFirstFailure);
        });
    }

    private static Optional<RuntimeException> refusal(Audit target, HttpRequestResponse exchange) {
        try {
            target.addRequestResponse(exchange);
            return Optional.empty();
        } catch (RuntimeException refused) {
            return Optional.of(refused);
        }
    }

    private void warnOncePerScan(OncePerScanWarning warning) {
        if (!audit.closed()) {
            warning.warnTo(eventLog);
        }
    }

    private void logFirstFailure(RuntimeException refused) {
        if (failureLogged.compareAndSet(false, true)) {
            eventLog.error(BURP_REFUSED_ERROR + refused.getMessage(), refused);
        }
    }

    private void awaitWorkerStopped() {
        try {
            worker.awaitTermination(closeWait.toMillis(), TimeUnit.MILLISECONDS);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }
}
