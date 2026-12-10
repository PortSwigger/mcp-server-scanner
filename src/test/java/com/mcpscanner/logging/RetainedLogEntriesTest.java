package com.mcpscanner.logging;

import com.mcpscanner.logging.McpEventLog.Level;
import com.mcpscanner.logging.McpEventLog.LogEntry;
import org.junit.jupiter.api.Test;

import java.time.Instant;

import static org.assertj.core.api.Assertions.assertThat;

class RetainedLogEntriesTest {

    @Test
    void aDebugLineNeverEvictsAnInfoOrWarningLine() {
        RetainedLogEntries entries = new RetainedLogEntries(2, 1_000);
        entries.add(entry(Level.INFO, "skipped oauth-token-audience"));
        entries.add(entry(Level.WARN, "session did not answer"));

        assertThat(entries.add(entry(Level.DEBUG, "check finished"))).extracting(LogEntry::message)
                .containsExactly("check finished");
        assertThat(entries.snapshot()).extracting(LogEntry::message)
                .containsExactly("skipped oauth-token-audience", "session did not answer");
    }

    @Test
    void theOldestLinesLeaveOnceTheTextBudgetIsSpent() {
        RetainedLogEntries entries = new RetainedLogEntries(100, 30);
        entries.add(entry(Level.INFO, "a".repeat(10)));
        entries.add(entry(Level.INFO, "b".repeat(10)));
        entries.add(entry(Level.INFO, "c".repeat(10)));

        assertThat(entries.add(entry(Level.INFO, "d".repeat(15)))).extracting(LogEntry::message)
                .containsExactly("a".repeat(10), "b".repeat(10));
        assertThat(entries.snapshot()).extracting(LogEntry::message).containsExactly("c".repeat(10), "d".repeat(15));
    }

    @Test
    void debugLinesLeaveFirstWhenTheTextBudgetIsSpent() {
        RetainedLogEntries entries = new RetainedLogEntries(100, 30);
        entries.add(entry(Level.INFO, "a".repeat(10)));
        entries.add(entry(Level.DEBUG, "b".repeat(10)));
        entries.add(entry(Level.INFO, "c".repeat(10)));

        entries.add(entry(Level.INFO, "d".repeat(10)));

        assertThat(entries.snapshot()).extracting(LogEntry::message)
                .containsExactly("a".repeat(10), "c".repeat(10), "d".repeat(10));
    }

    @Test
    void theStandardBufferHoldsTheInfoLinesOfAScanTenTimesTheOldCap() {
        RetainedLogEntries entries = new RetainedLogEntries();
        entries.add(entry(Level.INFO, "Scan check: oauth-token-audience — skipped (no baseline)"));
        for (int line = 0; line < 9_000; line++) {
            entries.add(entry(Level.INFO, "Scan check: ssrf-filter-bypass — skipped field MCP field: "
                    + "params.arguments.opts.tags[0] of tools/call echo at http://127.0.0.1:8200/mcp " + line));
        }

        assertThat(entries.snapshot()).first().extracting(LogEntry::message)
                .isEqualTo("Scan check: oauth-token-audience — skipped (no baseline)");
    }

    private static LogEntry entry(Level level, String message) {
        return new LogEntry(Instant.EPOCH, level, message, null, false);
    }
}
