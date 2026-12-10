package com.mcpscanner.passive;

import com.mcpscanner.logging.McpEventLog;

import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.IntFunction;

final class LeftOutExchanges {

    private final AtomicInteger unreported = new AtomicInteger();
    private final IntFunction<String> warning;

    LeftOutExchanges(IntFunction<String> warning) {
        this.warning = warning;
    }

    void add() {
        unreported.incrementAndGet();
    }

    void reportTo(McpEventLog eventLog) {
        int leftOut = unreported.getAndSet(0);
        if (leftOut > 0) {
            eventLog.warn(warning.apply(leftOut));
        }
    }
}
