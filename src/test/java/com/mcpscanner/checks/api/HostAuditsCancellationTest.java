package com.mcpscanner.checks.api;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.checks.shared.scancontext.CurrentScan;
import com.mcpscanner.checks.shared.scancontext.ScanContext;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class HostAuditsCancellationTest {

    private final Http http = mock(Http.class);
    private HttpRequestResponse onHost;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
        onHost = base();
    }

    @Test
    void aTrialEndingInACancelledScanLeavesItsHostToBeAuditedAgain() {
        ScriptedTrial trial = ScriptedTrial.settling(HostSettlement.SETTLED);
        HostAudits audits = new HostAudits(new ScriptedTrial.Check(trial));

        auditInCancelledScan(audits);
        audits.audit(onHost, http);

        assertThat(trial.runs).hasSize(2);
    }

    @Test
    void cancelledTrialsDoNotUseUpTheHostsInconclusiveAttempts() {
        ScriptedTrial trial = ScriptedTrial.settling(HostSettlement.INCONCLUSIVE);
        HostAudits audits = new HostAudits(new ScriptedTrial.Check(trial));

        for (int attempt = 0; attempt < HostAudits.MAX_INCONCLUSIVE_ATTEMPTS; attempt++) {
            auditInCancelledScan(audits);
        }
        audits.audit(onHost, http);

        assertThat(trial.runs).hasSize(HostAudits.MAX_INCONCLUSIVE_ATTEMPTS + 1);
    }

    private void auditInCancelledScan(HostAudits audits) {
        CurrentScan.within(Optional.of(new ScanContext(1, () -> true)), () -> audits.audit(onHost, http));
    }

    private static HttpRequestResponse base() {
        HttpService service = HttpService.httpService("a.test", 443, true);
        HttpRequestResponse base = mock(HttpRequestResponse.class);
        when(base.httpService()).thenReturn(service);
        return base;
    }
}
