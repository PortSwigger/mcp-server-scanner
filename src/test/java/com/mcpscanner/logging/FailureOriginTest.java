package com.mcpscanner.logging;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class FailureOriginTest {

    @Test
    void namesTheClassTheMessageAndTheFrameThatThrew() {
        IllegalStateException failure = new IllegalStateException("boom");
        failure.setStackTrace(new StackTraceElement[] {
                new StackTraceElement("com.mcpscanner.scan.BurpAuditRun", "activity", "BurpAuditRun.java", 27)});

        assertThat(FailureOrigin.describe(failure))
                .isEqualTo("IllegalStateException: boom, thrown at com.mcpscanner.scan.BurpAuditRun.activity(BurpAuditRun.java:27)");
    }

    @Test
    void namesTheExtensionFrameThatCalledIntoAnotherLibrary() {
        UnsupportedOperationException failure = new UnsupportedOperationException();
        failure.setStackTrace(new StackTraceElement[] {
                new StackTraceElement("burp.Zq3", "a", null, -1),
                new StackTraceElement("com.mcpscanner.scan.BurpAuditRun", "activity", "BurpAuditRun.java", 27),
                new StackTraceElement("com.mcpscanner.ui.widgets.UiReads", "logFailure", "UiReads.java", 53)});

        assertThat(FailureOrigin.describe(failure)).isEqualTo("UnsupportedOperationException, thrown at burp.Zq3.a(Unknown Source)"
                + ", called from com.mcpscanner.scan.BurpAuditRun.activity(BurpAuditRun.java:27)");
    }

    @Test
    void saysSoWhenAFailureHasNoStackTrace() {
        IllegalStateException failure = new IllegalStateException("boom");
        failure.setStackTrace(new StackTraceElement[0]);

        assertThat(FailureOrigin.describe(failure)).isEqualTo("IllegalStateException: boom, origin unknown");
    }
}
