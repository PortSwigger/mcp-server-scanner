package com.mcpscanner.client;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.http.ReceivedExchanges;
import com.mcpscanner.http.evidence.WireRecord;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class HandingOverTransportTest {

    private static final URI TARGET = URI.create("https://mcp.example.test:8443/mcp");
    private static final String CALL = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/call\"}";
    private static final String STREAMED = "event: message\ndata: {\"result\":{\"secret\":\"AKIA\"}}\n\n";

    private final List<HttpRequestResponse> handedOver = new CopyOnWriteArrayList<>();

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @Test
    void handsOverOneWireFaithfulExchangeWhenTheBodyIsClosed() throws Exception {
        HandingOverTransport transport = new HandingOverTransport(
                (request, timeout) -> streamedReply(Optional.of(jdkWire())), handedOver::add);

        try (ProtocolHttpResponse response = transport.send(post(), Duration.ofSeconds(1))) {
            assertThat(new String(response.body().readAllBytes(), StandardCharsets.UTF_8)).isEqualTo(STREAMED);
            assertThat(handedOver).isEmpty();
        }

        assertThat(handedOver).hasSize(1);
        HttpRequestResponse exchange = handedOver.get(0);
        assertThat(text(exchange.response().toByteArray().getBytes()))
                .isEqualTo("HTTP/1.1 200 OK\r\ncontent-type: text/event-stream\r\n\r\n" + STREAMED);
        assertThat(exchange.request().httpService().host()).isEqualTo("mcp.example.test");
        assertThat(exchange.request().httpService().port()).isEqualTo(8443);
        assertThat(exchange.request().httpService().secure()).isTrue();
    }

    @Test
    void handsOverNothingForAReplyWithoutAWireRecord() throws Exception {
        HandingOverTransport transport = new HandingOverTransport(
                (request, timeout) -> streamedReply(Optional.empty()), handedOver::add);

        try (ProtocolHttpResponse response = transport.send(post(), Duration.ofSeconds(1))) {
            response.body().readAllBytes();
        }

        assertThat(handedOver).isEmpty();
    }

    @Test
    void returnsTheBodyUnchangedToTheCaller() throws Exception {
        HandingOverTransport transport = new HandingOverTransport(
                (request, timeout) -> streamedReply(Optional.of(jdkWire())), handedOver::add);

        try (ProtocolHttpResponse response = transport.send(post(), Duration.ofSeconds(1))) {
            assertThat(response.status()).isEqualTo(200);
            assertThat(response.uri()).isEqualTo(TARGET);
            assertThat(response.body().readAllBytes()).isEqualTo(STREAMED.getBytes(StandardCharsets.UTF_8));
        }
    }

    @Test
    void returnsTheBodyStreamUnwrappedAndBuildsNothingWhileNothingAccepts() throws Exception {
        InputStream body = new ByteArrayInputStream(STREAMED.getBytes(StandardCharsets.UTF_8));
        WireRecord wire = mock(WireRecord.class);
        HandingOverTransport transport = new HandingOverTransport(
                (request, timeout) -> new ProtocolHttpResponse(200, Map.of(), body, TARGET, Optional.of(wire)),
                notAccepting());

        try (ProtocolHttpResponse response = transport.send(post(), Duration.ofSeconds(1))) {
            assertThat(response.body()).isSameAs(body);
            response.body().readAllBytes();
        }

        assertThat(handedOver).isEmpty();
        verifyNoInteractions(wire);
    }

    @Test
    void anEvidenceBuildFailureNeverThrowsIntoClosingTheBody() throws Exception {
        WireRecord wire = mock(WireRecord.class);
        when(wire.withBodyAsRead(any(), anyBoolean())).thenThrow(new IllegalStateException("unreadable wire"));
        HandingOverTransport transport = new HandingOverTransport(
                (request, timeout) -> streamedReply(Optional.of(wire)), handedOver::add);

        ProtocolHttpResponse response = transport.send(post(), Duration.ofSeconds(1));
        response.body().readAllBytes();

        assertThatCode(response::close).doesNotThrowAnyException();
        assertThat(handedOver).isEmpty();
    }

    @Test
    void aReplyOverThePassiveLimitIsNeitherCompletedNorHandedOverButReportedOversized() throws Exception {
        byte[] large = new byte[3 * 1024 * 1024];
        WireRecord wire = mock(WireRecord.class);
        List<String> oversized = new CopyOnWriteArrayList<>();
        HandingOverTransport transport = new HandingOverTransport((request, timeout) -> new ProtocolHttpResponse(
                200, Map.of(), new ByteArrayInputStream(large), TARGET, Optional.of(wire)),
                limitedTo(256 * 1024, oversized));

        try (ProtocolHttpResponse response = transport.send(post(), Duration.ofSeconds(1))) {
            assertThat(response.body().readAllBytes()).hasSize(large.length);
        }

        assertThat(handedOver).isEmpty();
        assertThat(oversized).hasSize(1);
        verifyNoInteractions(wire);
    }

    @Test
    void aReplyWithinThePassiveLimitIsStillHandedOver() throws Exception {
        List<String> oversized = new CopyOnWriteArrayList<>();
        HandingOverTransport transport = new HandingOverTransport(
                (request, timeout) -> streamedReply(Optional.of(jdkWire())),
                limitedTo(STREAMED.length(), oversized));

        try (ProtocolHttpResponse response = transport.send(post(), Duration.ofSeconds(1))) {
            response.body().readAllBytes();
        }

        assertThat(handedOver).hasSize(1);
        assertThat(oversized).isEmpty();
    }

    private ReceivedExchanges limitedTo(long limit, List<String> oversized) {
        return new ReceivedExchanges() {
            @Override
            public void received(HttpRequestResponse exchange) {
                handedOver.add(exchange);
            }

            @Override
            public long exchangeLimit() {
                return limit;
            }

            @Override
            public void oversized() {
                oversized.add("oversized");
            }
        };
    }

    private ReceivedExchanges notAccepting() {
        return new ReceivedExchanges() {
            @Override
            public void received(HttpRequestResponse exchange) {
                handedOver.add(exchange);
            }

            @Override
            public boolean accepting() {
                return false;
            }
        };
    }

    private static ProtocolHttpRequest post() {
        return new ProtocolHttpRequest(TARGET, "POST", Map.of("Authorization", "Bearer secret"), CALL);
    }

    private static ProtocolHttpResponse streamedReply(Optional<WireRecord> wire) {
        InputStream body = new ByteArrayInputStream(STREAMED.getBytes(StandardCharsets.UTF_8));
        return new ProtocolHttpResponse(200, Map.of("content-type", List.of("text/event-stream")), body, TARGET,
                wire);
    }

    @SuppressWarnings("unchecked")
    private static WireRecord jdkWire() {
        java.net.http.HttpResponse<InputStream> head = mock(java.net.http.HttpResponse.class);
        when(head.statusCode()).thenReturn(200);
        when(head.version()).thenReturn(java.net.http.HttpClient.Version.HTTP_1_1);
        when(head.headers()).thenReturn(java.net.http.HttpHeaders.of(
                Map.of("content-type", List.of("text/event-stream")), (name, value) -> true));
        java.net.http.HttpRequest sent = java.net.http.HttpRequest.newBuilder(TARGET)
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString(CALL)).build();
        return WireRecord.ofJdk(sent, CALL.getBytes(StandardCharsets.UTF_8), head);
    }

    private static String text(byte[] bytes) {
        return new String(bytes, StandardCharsets.ISO_8859_1);
    }
}
