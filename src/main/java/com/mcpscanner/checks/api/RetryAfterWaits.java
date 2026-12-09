package com.mcpscanner.checks.api;

import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

public final class RetryAfterWaits {

    private final BooleanSupplier onWaitingThread;
    private final BooleanSupplier stillWanted;
    private final Predicate<HttpRequest> resendable;

    private RetryAfterWaits(BooleanSupplier onWaitingThread, BooleanSupplier stillWanted,
                            Predicate<HttpRequest> resendable) {
        this.onWaitingThread = onWaitingThread;
        this.stillWanted = stillWanted;
        this.resendable = resendable;
    }

    public static RetryAfterWaits onAnyThread(BooleanSupplier stillWanted) {
        return new RetryAfterWaits(() -> true, stillWanted, request -> true);
    }

    public static RetryAfterWaits onThisThreadOnly(BooleanSupplier stillWanted) {
        Thread owner = Thread.currentThread();
        return new RetryAfterWaits(() -> Thread.currentThread() == owner, stillWanted, request -> true);
    }

    public RetryAfterWaits resendingOnly(Predicate<HttpRequest> resendableRequests) {
        return new RetryAfterWaits(onWaitingThread, stillWanted, resendableRequests);
    }

    boolean onWaitingThread() {
        return onWaitingThread.getAsBoolean();
    }

    boolean stillWanted() {
        return stillWanted.getAsBoolean();
    }

    boolean resendable(HttpRequest request) {
        return resendable.test(request);
    }
}
