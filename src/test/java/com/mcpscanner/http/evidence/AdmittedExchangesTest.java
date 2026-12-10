package com.mcpscanner.http.evidence;

import com.mcpscanner.http.ReceivedExchanges;
import com.mcpscanner.mcp.ScannerSentinels;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AdmittedExchangesTest {

    private final ReceivedExchanges admitted = mock(ReceivedExchanges.class);
    private final List<RuntimeException> unadmitted = new ArrayList<>();
    private final AdmittedExchanges exchanges = new AdmittedExchanges(admitted, request -> false,
            new ReportedEvidence(ScannerSentinels.ALL), unadmitted::add);

    @Test
    void acceptsWhatTheAdmittedSinkAccepts() {
        when(admitted.accepting()).thenReturn(true);
        assertThat(exchanges.accepting()).isTrue();

        when(admitted.accepting()).thenReturn(false);
        assertThat(exchanges.accepting()).isFalse();
    }

    @Test
    void anEvidenceBuildFailureIsReportedLikeAnUnreadableExchange() {
        IllegalStateException unreadable = new IllegalStateException("unreadable wire");

        exchanges.unbuilt(unreadable);

        assertThat(unadmitted).containsExactly(unreadable);
    }

    @Test
    void takesTheSizeLimitAndOversizedReportsFromTheAdmittedSink() {
        when(admitted.exchangeLimit()).thenReturn(262_144L);

        exchanges.oversized();

        assertThat(exchanges.exchangeLimit()).isEqualTo(262_144L);
        verify(admitted).oversized();
    }
}
