package com.mcpscanner.scan;

import burp.api.montoya.scanner.audit.Audit;
import org.junit.jupiter.api.Test;

import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class BurpAuditRunTest {

    private final Audit audit = mock(Audit.class);
    private final BurpAuditRun run = new BurpAuditRun(audit);
    private final AtomicInteger ends = new AtomicInteger();

    @Test
    void cancellingDeletesTheAuditAndEndsItWithoutReadingItsIssues() {
        run.whenEnded(ends::incrementAndGet);

        run.cancel();

        verify(audit).delete();
        verify(audit, never()).issues();
        assertThat(ends).hasValue(1);
    }

    @Test
    void anAuditBurpReportsFinishedEndsOnceHoweverOftenItIsPolled() {
        run.whenEnded(ends::incrementAndGet);
        when(audit.statusMessage()).thenReturn("Finished");

        run.activity();
        run.activity();
        run.cancel();

        assertThat(ends).hasValue(1);
    }

    @Test
    void aListenerAddedAfterTheEndRunsAtOnce() {
        run.cancel();

        run.whenEnded(ends::incrementAndGet);

        assertThat(ends).hasValue(1);
    }

    @Test
    void aRunningAuditDoesNotEnd() {
        run.whenEnded(ends::incrementAndGet);
        when(audit.statusMessage()).thenReturn("Auditing");

        run.activity();

        assertThat(ends).hasValue(0);
    }

    @Test
    void aFinishedAuditStaysTrackedSoTheScanBarKeepsItsOldBehaviour() {
        when(audit.statusMessage()).thenReturn("Finished");
        run.activity();

        assertThat(run.isFinished()).isFalse();
    }

    @Test
    void aProgressReadBurpRefusesKeepsTheLastCountsAndIsReported() {
        java.util.List<RuntimeException> refused = new java.util.ArrayList<>();
        BurpAuditRun reporting = new BurpAuditRun(audit, refused::add);
        when(audit.issues()).thenReturn(java.util.List.of());
        UnsupportedOperationException refusal = new UnsupportedOperationException();
        when(audit.requestCount()).thenReturn(4).thenThrow(refusal);

        assertThat(reporting.activity()).isEqualTo(ScanActivity.burpAudit(4, 0));
        assertThat(reporting.activity()).isEqualTo(ScanActivity.burpAudit(4, 0));
        assertThat(refused).containsExactly(refusal);
    }

    @Test
    void anAuditWhoseFirstProgressReadIsRefusedShowsAsARunningAuditWithNoCountsYet() {
        BurpAuditRun reporting = new BurpAuditRun(audit, refusal -> { });
        when(audit.statusMessage()).thenThrow(new UnsupportedOperationException());

        assertThat(reporting.activity()).isEqualTo(ScanActivity.burpAudit(0, 0));
    }

    @Test
    void anIssueReadBurpAlwaysRefusesStillLetsTheRequestCountUpdateWithNoIssueCount() {
        BurpAuditRun reporting = new BurpAuditRun(audit, refusal -> { });
        when(audit.issues()).thenThrow(new UnsupportedOperationException("Currently unsupported."));
        when(audit.requestCount()).thenReturn(5).thenReturn(9);

        assertThat(reporting.activity()).isEqualTo(ScanActivity.burpAuditWithoutIssueCount(5));
        assertThat(reporting.activity()).isEqualTo(ScanActivity.burpAuditWithoutIssueCount(9));
    }

    @Test
    void aRefusalRepeatedOnEveryReadIsReportedOncePerAudit() {
        java.util.List<RuntimeException> refused = new java.util.ArrayList<>();
        BurpAuditRun reporting = new BurpAuditRun(audit, refused::add);
        when(audit.issues()).thenThrow(new UnsupportedOperationException("Currently unsupported."));
        when(audit.statusMessage()).thenThrow(new UnsupportedOperationException("Currently unsupported."));

        reporting.activity();
        reporting.activity();
        reporting.activity();

        assertThat(refused).hasSize(1);
    }

    @Test
    void anIssueCountBurpOnceGaveIsKeptWhenALaterIssueReadIsRefused() {
        BurpAuditRun reporting = new BurpAuditRun(audit, refusal -> { });
        when(audit.issues()).thenReturn(java.util.List.of(mock(burp.api.montoya.scanner.audit.issues.AuditIssue.class)))
                .thenThrow(new UnsupportedOperationException());
        when(audit.requestCount()).thenReturn(2).thenReturn(6);

        reporting.activity();

        assertThat(reporting.activity()).isEqualTo(ScanActivity.burpAudit(6, 1));
    }
}
