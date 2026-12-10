package com.mcpscanner;

import com.mcpscanner.http.ReceivedExchanges;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class BoundReceivedExchangesTest {

    private final BoundReceivedExchanges bound = new BoundReceivedExchanges();

    @Test
    void acceptsNothingUntilBound() {
        assertThat(bound.accepting()).isFalse();
    }

    @Test
    void acceptsWhatTheBoundSinkAccepts() {
        ReceivedExchanges sink = mock(ReceivedExchanges.class);
        bound.bindTo(sink);

        when(sink.accepting()).thenReturn(true);
        assertThat(bound.accepting()).isTrue();

        when(sink.accepting()).thenReturn(false);
        assertThat(bound.accepting()).isFalse();
    }

    @Test
    void passesAnEvidenceBuildFailureToTheBoundSink() {
        ReceivedExchanges sink = mock(ReceivedExchanges.class);
        bound.bindTo(sink);
        IllegalStateException unreadable = new IllegalStateException("unreadable wire");

        bound.unbuilt(unreadable);

        verify(sink).unbuilt(unreadable);
    }

    @Test
    void takesTheSizeLimitAndOversizedReportsFromTheBoundSink() {
        ReceivedExchanges sink = mock(ReceivedExchanges.class);
        when(sink.exchangeLimit()).thenReturn(262_144L);
        bound.bindTo(sink);

        bound.oversized();

        assertThat(bound.exchangeLimit()).isEqualTo(262_144L);
        verify(sink).oversized();
    }
}
