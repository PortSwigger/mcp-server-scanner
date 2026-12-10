package com.mcpscanner.passive;

import com.mcpscanner.logging.McpEventLog;

import java.util.concurrent.atomic.AtomicBoolean;

final class OncePerScanWarning {

    private final String message;
    private final AtomicBoolean warned = new AtomicBoolean();

    OncePerScanWarning(String message) {
        this.message = message;
    }

    void rearm() {
        warned.set(false);
    }

    void warnTo(McpEventLog eventLog) {
        if (warned.compareAndSet(false, true)) {
            eventLog.warn(message);
        }
    }
}
