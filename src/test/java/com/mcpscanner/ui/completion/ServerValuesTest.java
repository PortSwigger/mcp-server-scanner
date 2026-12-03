package com.mcpscanner.ui.completion;

import com.mcpscanner.client.CompletionOutcome;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ServerValuesTest {

    @Test
    void keepsEachValueExactlyAndHeadsThemWithTheCountsTheServerGave() {
        assertThat(ServerValues.of(new CompletionOutcome.Values(List.of("python", "pytorch"), 10, true)))
                .isEqualTo(new ServerValues(List.of("python", "pytorch"), "2 values from the server (10 in all), "
                        + "more available"));
    }

    @Test
    void omitsCountsTheServerDidNotGive() {
        assertThat(ServerValues.of(new CompletionOutcome.Values(List.of("a"), null, null)).heading())
                .isEqualTo("1 value from the server");
    }

    @Test
    void saysSoWhenThereAreNoValues() {
        assertThat(ServerValues.of(new CompletionOutcome.Values(List.of(), 0, false)))
                .isEqualTo(new ServerValues(List.of(), "The server suggested no values."));
    }

    @Test
    void describesAFailureAndTheMissingCapabilityWithoutSpoofableLines() {
        assertThat(ServerValues.of(new CompletionOutcome.Failed("JSON-RPC error -32602: bad\nline")).heading())
                .isEqualTo("The server could not be asked: JSON-RPC error -32602: bad\\nline");
        assertThat(ServerValues.of(new CompletionOutcome.NotAdvertised()).heading())
                .isEqualTo(CompletionAvailability.NOT_ADVERTISED.unavailableReason());
    }

    @Test
    void describesAnExceptionWithoutAMessageByItsKind() {
        assertThat(ServerValues.failure(new IllegalStateException()).heading())
                .isEqualTo("The server could not be asked: IllegalStateException");
    }
}
