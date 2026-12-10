package com.mcpscanner.client;

import com.mcpscanner.testutil.ScriptedProtocolTransport;
import com.mcpscanner.testutil.ScriptedProtocolTransport.ScriptedIoFailure;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class StreamingRouteWatchTest {

    private static final Duration TIMEOUT = Duration.ofSeconds(5);
    private static final URI ENDPOINT = URI.create("https://mcp.example.test/mcp");

    private final List<URI> streaming = new ArrayList<>();

    @Test
    void aRouteWhoseReplyStreamsIsRecorded() throws Exception {
        watching(replyOfType("text/event-stream; charset=utf-8")).send(initialize(), TIMEOUT);

        assertThat(streaming).containsExactly(ENDPOINT);
    }

    @Test
    void aRouteWhoseReplyIsJsonIsNotRecorded() throws Exception {
        watching(replyOfType("application/json")).send(initialize(), TIMEOUT);

        assertThat(streaming).isEmpty();
    }

    @Test
    void aRouteBurpRefusedAsStreamedIsRecordedAndTheRefusalStillReachesTheCaller() {
        ProtocolHttpTransport refusing = new ScriptedProtocolTransport(request -> {
            throw new ScriptedIoFailure(new BurpStreamingResponseException(request.uri()));
        });

        assertThatThrownBy(() -> watching(refusing).send(initialize(), TIMEOUT))
                .isInstanceOf(BurpStreamingResponseException.class);
        assertThat(streaming).containsExactly(ENDPOINT);
    }

    private StreamingRouteWatch watching(ProtocolHttpTransport delegate) {
        return new StreamingRouteWatch(delegate, streaming::add);
    }

    private static ProtocolHttpTransport replyOfType(String contentType) {
        return new ScriptedProtocolTransport(request -> new ProtocolHttpResponse(200,
                Map.of("Content-Type", List.of(contentType)), new ByteArrayInputStream(new byte[0]), request.uri()));
    }

    private static ProtocolHttpRequest initialize() {
        return new ProtocolHttpRequest(ENDPOINT, "POST", Map.of(),
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"initialize\"}");
    }
}
