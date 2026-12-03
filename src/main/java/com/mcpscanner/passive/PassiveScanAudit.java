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

    public static final int DEFAULT_CAPACITY = 1_000;

    static final String QUEUE_FULL_WARNING = "Burp's passive scan is falling behind: received exchanges are being "
            + "dropped instead of passively scanned until it catches up.";
    static final String BURP_REFUSED_ERROR = "Burp refused a received exchange for passive scanning: ";
    static final String AUDIT_RESTARTED = "Burp's passive-scan audit refused an exchange (was its task deleted?); "
            + "started a new passive-only audit: ";

    private static final Duration CLOSE_WAIT = Duration.ofSeconds(5);

    private final BooleanSupplier enabled;
    private final RestartableAudit audit;
    private final McpEventLog eventLog;
    private final Duration closeWait;
    private final ExecutorService worker;
    private final AtomicBoolean dropWarned = new AtomicBoolean();
    private final AtomicBoolean failureLogged = new AtomicBoolean();

    public PassiveScanAudit(BooleanSupplier enabled, Supplier<Audit> audits, McpEventLog eventLog, int capacity) {
        this(enabled, audits, eventLog, capacity, CLOSE_WAIT);
    }

    PassiveScanAudit(BooleanSupplier enabled, Supplier<Audit> audits, McpEventLog eventLog, int capacity,
                     Duration closeWait) {
        this.enabled = Objects.requireNonNull(enabled);
        this.audit = new RestartableAudit(audits);
        this.eventLog = Objects.requireNonNull(eventLog);
        this.closeWait = Objects.requireNonNull(closeWait);
        this.worker = BoundedDaemonWorker.start("mcp-passive-scan-handoff", capacity);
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
        try {
            worker.execute(() -> addToAudit(exchange));
        } catch (RejectedExecutionException full) {
            warnOnceAboutDropsUnlessClosed();
        }
    }

    @Override
    public void close() {
        audit.close();
        worker.shutdownNow();
        awaitWorkerStopped();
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

    private void warnOnceAboutDropsUnlessClosed() {
        if (!audit.closed() && dropWarned.compareAndSet(false, true)) {
            eventLog.warn(QUEUE_FULL_WARNING);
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
