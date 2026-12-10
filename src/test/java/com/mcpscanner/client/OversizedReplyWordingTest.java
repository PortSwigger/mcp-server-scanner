package com.mcpscanner.client;

import com.mcpscanner.core.protocol.McpRequests;
import com.mcpscanner.mcp.BoundedBodyReader;
import com.mcpscanner.mcp.ServerPings;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.InputStream;
import java.net.URI;
import java.time.Duration;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OversizedReplyWordingTest {

    private static final String LIMIT_MESSAGE = "Reply is larger than the 8388608-byte reply limit";
    private static final URI ENDPOINT = URI.create("http://127.0.0.1/mcp");

    @Test
    void theBoundedReaderNamesTheReplyLimit() {
        assertThatThrownBy(() -> BoundedBodyReader.readBytes(oversizedBody("")))
                .hasMessage(LIMIT_MESSAGE);
    }

    @ParameterizedTest
    @ValueSource(strings = {"application/json", "text/event-stream"})
    void anExchangeOverTheLimitFailsWithOnlyTheReplyLimitMessage(String contentType) {
        ProtocolHttpExchange exchange = new ProtocolHttpExchange(
                (request, timeout) -> new ProtocolHttpResponse(200, Map.of("Content-Type", List.of(contentType)),
                        oversizedBody(contentType.equals("text/event-stream") ? "data: " : ""), ENDPOINT),
                Duration.ofSeconds(10), new ServerPings(() -> false));
        try {
            assertThatThrownBy(() -> exchange.exchange(ENDPOINT,
                    McpRequests.modern("tools/list", "client", "1", null, 1L)))
                    .hasMessage(LIMIT_MESSAGE);
        } finally {
            exchange.stop();
        }
    }

    private static InputStream oversizedBody(String prefix) {
        return new InputStream() {
            private int remaining = BoundedBodyReader.MAX_RESPONSE_BYTES * 2;
            private int prefixAt;

            @Override
            public int read() {
                if (prefixAt < prefix.length()) {
                    return prefix.charAt(prefixAt++);
                }
                return remaining-- > 0 ? 'x' : -1;
            }
        };
    }
}
