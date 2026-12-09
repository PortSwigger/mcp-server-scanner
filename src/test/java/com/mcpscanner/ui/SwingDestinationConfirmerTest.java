package com.mcpscanner.ui;

import com.mcpscanner.logging.McpEventLog;
import org.junit.jupiter.api.Test;

import javax.swing.SwingUtilities;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

class SwingDestinationConfirmerTest {

    @Test
    void aHeadlessJvmDeniesWithoutPromptingAndLogsWhy() {
        McpEventLog log = mock(McpEventLog.class);
        AtomicBoolean prompted = new AtomicBoolean();
        SwingDestinationConfirmer confirmer = new SwingDestinationConfirmer(log, () -> true, reason -> {
            prompted.set(true);
            return true;
        });

        assertThat(confirmer.confirm(OAuthDestinationDialogTest.PLAIN_HTTP)).isFalse();
        assertThat(prompted).isFalse();
        verify(log).warn("Suspicious OAuth destination prompt suppressed (headless JVM): flagged");
    }

    @Test
    void promptsOnTheEdtFromABackgroundThreadAndReturnsTheAnswer() {
        AtomicBoolean onEdt = new AtomicBoolean();
        SwingDestinationConfirmer confirmer = new SwingDestinationConfirmer(McpEventLog.noop(), () -> false,
                reason -> {
                    onEdt.set(SwingUtilities.isEventDispatchThread());
                    return true;
                });

        assertThat(confirmer.confirm(OAuthDestinationDialogTest.PLAIN_HTTP)).isTrue();
        assertThat(onEdt).isTrue();
    }

    @Test
    void aFailingPromptDeniesAndLogs() {
        McpEventLog log = mock(McpEventLog.class);
        SwingDestinationConfirmer confirmer = new SwingDestinationConfirmer(log, () -> false, reason -> {
            throw new IllegalStateException("boom");
        });

        assertThat(confirmer.confirm(OAuthDestinationDialogTest.PLAIN_HTTP)).isFalse();
        verify(log).warn(org.mockito.ArgumentMatchers.startsWith("Suspicious OAuth destination prompt failed"));
    }
}
