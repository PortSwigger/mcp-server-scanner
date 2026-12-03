package com.mcpscanner.http;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.Objects;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.BooleanSupplier;

public final class CancellableHttp extends ForwardingHttp {

    private final BooleanSupplier cancelled;
    private final AtomicBoolean refused = new AtomicBoolean();

    public CancellableHttp(Http delegate, BooleanSupplier cancelled) {
        super(delegate);
        this.cancelled = Objects.requireNonNull(cancelled);
    }

    public boolean refusedAfterCancel() {
        return refused.get();
    }

    @Override
    protected HttpRequest outgoing(HttpRequest request) {
        if (cancelled.getAsBoolean() && !CleanupSends.active()) {
            refused.set(true);
            throw new CancelledScanSend();
        }
        return request;
    }
}
