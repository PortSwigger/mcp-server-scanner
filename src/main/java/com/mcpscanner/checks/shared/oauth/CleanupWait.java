package com.mcpscanner.checks.shared.oauth;

import burp.api.montoya.http.message.responses.HttpResponse;
import com.mcpscanner.mcp.RetryAfter;
import com.mcpscanner.mcp.Sleeper;

import java.time.Duration;

final class CleanupWait {

    private final Sleeper sleeper;
    private Duration remaining = RetryAfter.LONGEST_HONOURED;

    CleanupWait(Sleeper sleeper) {
        this.sleeper = sleeper;
    }

    synchronized void waitOut(HttpResponse rateLimited) {
        Duration asked = rateLimited == null ? Duration.ZERO : RetryAfter.delaySeconds(rateLimited).orElse(Duration.ZERO);
        Duration wait = asked.compareTo(remaining) > 0 ? remaining : asked;
        remaining = remaining.minus(wait);
        if (wait.isZero() || wait.isNegative()) {
            return;
        }
        try {
            sleeper.sleep(wait);
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }
}
