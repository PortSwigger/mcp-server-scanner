package com.mcpscanner.ui;

import com.mcpscanner.logging.McpEventLog.Level;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class LogLevelFilterTest {

    @Test
    void allAcceptsEveryLevelIncludingDebug() {
        assertThat(Level.values()).allMatch(LogLevelFilter.ALL::accepts);
    }

    @Test
    void eachLevelFilterAcceptsItsLevelAndAbove() {
        assertThat(LogLevelFilter.INFO.accepts(Level.DEBUG)).isFalse();
        assertThat(LogLevelFilter.INFO.accepts(Level.INFO)).isTrue();
        assertThat(LogLevelFilter.INFO.accepts(Level.WARN)).isTrue();
        assertThat(LogLevelFilter.INFO.accepts(Level.ERROR)).isTrue();
        assertThat(LogLevelFilter.WARNINGS.accepts(Level.INFO)).isFalse();
        assertThat(LogLevelFilter.WARNINGS.accepts(Level.WARN)).isTrue();
        assertThat(LogLevelFilter.WARNINGS.accepts(Level.ERROR)).isTrue();
        assertThat(LogLevelFilter.ERRORS.accepts(Level.WARN)).isFalse();
        assertThat(LogLevelFilter.ERRORS.accepts(Level.ERROR)).isTrue();
    }

    @Test
    void labelsReadAsPlainWordsAndDebugIsAll() {
        assertThat(LogLevelFilter.values()).extracting(LogLevelFilter::toString)
                .containsExactly("All", "Info", "Warnings", "Errors");
    }
}
