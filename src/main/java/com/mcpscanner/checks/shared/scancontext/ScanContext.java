package com.mcpscanner.checks.shared.scancontext;

import java.util.Optional;
import java.util.function.BooleanSupplier;

public record ScanContext(long scanId, ScanNotices notices, Optional<String> testedRequest,
                          BooleanSupplier cancellation, Runnable unansweredInvocation) {

    private static final BooleanSupplier NEVER_CANCELLED = () -> false;
    private static final Runnable UNCOUNTED = () -> { };

    public ScanContext(long scanId) {
        this(scanId, NEVER_CANCELLED);
    }

    public ScanContext(long scanId, BooleanSupplier cancellation) {
        this(scanId, cancellation, UNCOUNTED);
    }

    public ScanContext(long scanId, BooleanSupplier cancellation, Runnable unansweredInvocation) {
        this(scanId, new ScanNotices(), Optional.empty(), cancellation, unansweredInvocation);
    }

    public ScanContext forRequest(String request) {
        return new ScanContext(scanId, notices, Optional.of(request), cancellation, unansweredInvocation);
    }

    public boolean cancelled() {
        return cancellation.getAsBoolean();
    }

    public void invocationUnanswered() {
        unansweredInvocation.run();
    }
}
