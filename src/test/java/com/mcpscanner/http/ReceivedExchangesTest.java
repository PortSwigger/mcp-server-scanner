package com.mcpscanner.http;

import burp.api.montoya.http.message.HttpRequestResponse;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.Mockito.mock;

class ReceivedExchangesTest {

    private final List<HttpRequestResponse> received = new ArrayList<>();
    private final List<RuntimeException> unbuilt = new ArrayList<>();

    @Test
    void nothingListensToNone() {
        assertThat(ReceivedExchanges.NONE.accepting()).isFalse();
    }

    @Test
    void handsOverEveryBuiltExchange() {
        HttpRequestResponse post = mock(HttpRequestResponse.class);
        HttpRequestResponse event = mock(HttpRequestResponse.class);

        sink(true).received(() -> List.of(post, event));

        assertThat(received).containsExactly(post, event);
    }

    @Test
    void buildsNothingWhileTheSinkIsNotAccepting() {
        AtomicBoolean built = new AtomicBoolean();

        sink(false).received(() -> {
            built.set(true);
            return List.of(mock(HttpRequestResponse.class));
        });

        assertThat(built).isFalse();
        assertThat(received).isEmpty();
    }

    @Test
    void anEvidenceBuildFailureGoesToTheSinkInsteadOfTheCaller() {
        IllegalStateException unreadable = new IllegalStateException("unreadable wire");

        assertThatCode(() -> sink(true).received(() -> {
            throw unreadable;
        })).doesNotThrowAnyException();

        assertThat(unbuilt).containsExactly(unreadable);
        assertThat(received).isEmpty();
    }

    private ReceivedExchanges sink(boolean accepting) {
        return new ReceivedExchanges() {
            @Override
            public void received(HttpRequestResponse exchange) {
                received.add(exchange);
            }

            @Override
            public boolean accepting() {
                return accepting;
            }

            @Override
            public void unbuilt(RuntimeException failure) {
                unbuilt.add(failure);
            }
        };
    }
}
