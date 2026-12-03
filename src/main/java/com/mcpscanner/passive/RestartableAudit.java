package com.mcpscanner.passive;

import burp.api.montoya.scanner.audit.Audit;

import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Supplier;

final class RestartableAudit {

    private final Supplier<Audit> audits;
    private final AtomicReference<Audit> current = new AtomicReference<>();
    private volatile boolean closed;

    RestartableAudit(Supplier<Audit> audits) {
        this.audits = Objects.requireNonNull(audits);
    }

    Optional<Audit> started() {
        if (closed) {
            return Optional.empty();
        }
        Audit existing = current.get();
        return existing != null ? Optional.of(existing) : startFresh();
    }

    void forget(Audit refusing) {
        current.compareAndSet(refusing, null);
    }

    boolean closed() {
        return closed;
    }

    void close() {
        closed = true;
        Optional.ofNullable(current.getAndSet(null)).ifPresent(Audit::delete);
    }

    private Optional<Audit> startFresh() {
        Audit fresh = audits.get();
        current.set(fresh);
        if (closed) {
            deleteUnlessCloseDid(fresh);
            return Optional.empty();
        }
        return Optional.of(fresh);
    }

    private void deleteUnlessCloseDid(Audit fresh) {
        if (current.compareAndSet(fresh, null)) {
            fresh.delete();
        }
    }
}
