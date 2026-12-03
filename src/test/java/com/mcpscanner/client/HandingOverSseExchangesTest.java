package com.mcpscanner.client;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.core.protocol.McpFlow;
import com.mcpscanner.core.protocol.McpRequests;
import com.mcpscanner.http.ReceivedExchanges;
import com.mcpscanner.http.evidence.WireRecord;
import com.mcpscanner.mcp.RawSseFrame;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpHeaders;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class HandingOverSseExchangesTest {

    private static final URI MESSAGES = URI.create("https://mcp.example.test/messages?session=1");
    private static final String CALL = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\"}";
    private static final String NOTIFICATION = "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/initialized\"}";
    private static final RawSseFrame ANSWER = frame("event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{}}\n\n");

    private final List<HttpRequestResponse> handedOver = new CopyOnWriteArrayList<>();
    private SseStreamOpening opening;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
        opening = SseStreamOpenings.of("https://mcp.example.test/sse", Map.of(),
                Map.of("content-type", List.of("text/event-stream")));
    }

    @Test
    void anAcceptedPostIsHandedOverOnceWithTheEventThatAnswersIt() {
        HandingOverSseExchanges listener = new HandingOverSseExchanges(handedOver::add);

        listener.messagePosted(opening, request(CALL), posted(CALL, 202, ""));
        assertThat(handedOver).isEmpty();
        listener.eventReceived(opening, ANSWER);
        listener.eventReceived(opening, ANSWER);

        assertThat(handedOver).extracting(item -> item.request().method()).containsExactly("POST", "GET");
    }

    @Test
    void aRefusedPostIsHandedOverAtOnceWithItsOwnReplyAndNeverAgain() {
        HandingOverSseExchanges listener = new HandingOverSseExchanges(handedOver::add);

        listener.messagePosted(opening, request(CALL), posted(CALL, 401, "{\"error\":\"unauthorized\"}"));
        listener.eventReceived(opening, ANSWER);

        assertThat(handedOver).hasSize(1);
        assertThat(text(handedOver.get(0).response().toByteArray().getBytes()))
                .startsWith("HTTP/1.1 401").endsWith("{\"error\":\"unauthorized\"}");
    }

    @Test
    void aNotificationReplyCarryingABodyIsHandedOverWithItsPost() {
        HandingOverSseExchanges listener = new HandingOverSseExchanges(handedOver::add);

        listener.messagePosted(opening, request(NOTIFICATION), posted(NOTIFICATION, 200, "{\"debug\":\"x\"}"));

        assertThat(handedOver).hasSize(1);
        assertThat(handedOver.get(0).request().bodyToString()).isEqualTo(NOTIFICATION);
    }

    @Test
    void aBareAcknowledgementOfANotificationIsNotHandedOver() {
        HandingOverSseExchanges listener = new HandingOverSseExchanges(handedOver::add);

        listener.messagePosted(opening, request(NOTIFICATION), posted(NOTIFICATION, 202, ""));
        listener.messagePosted(opening, request(NOTIFICATION), posted(NOTIFICATION, 202, "Accepted"));

        assertThat(handedOver).isEmpty();
    }

    @Test
    void buildsNothingWhileNothingAccepts() {
        WireRecord wire = mock(WireRecord.class);
        HandingOverSseExchanges listener = new HandingOverSseExchanges(notAccepting());

        listener.messagePosted(opening, request(CALL),
                new SseMessagePost(new McpFlow.HttpResponse(500, Map.of(), "boom", true), Optional.of(wire)));

        verifyNoInteractions(wire);
        assertThat(handedOver).isEmpty();
    }

    @Test
    void anEvidenceBuildFailureNeverThrowsIntoTheSession() {
        WireRecord wire = mock(WireRecord.class);
        when(wire.evidence()).thenThrow(new IllegalStateException("unreadable wire"));
        HandingOverSseExchanges listener = new HandingOverSseExchanges(handedOver::add);

        assertThatCode(() -> listener.messagePosted(opening, request(CALL),
                new SseMessagePost(new McpFlow.HttpResponse(500, Map.of(), "boom", true), Optional.of(wire))))
                .doesNotThrowAnyException();
        assertThat(handedOver).isEmpty();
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

    private static McpRequests.Request request(String body) {
        return new McpRequests.Request(body, Map.of());
    }

    @SuppressWarnings("unchecked")
    private static SseMessagePost posted(String body, int status, String reply) {
        java.net.http.HttpResponse<InputStream> head = mock(java.net.http.HttpResponse.class);
        when(head.statusCode()).thenReturn(status);
        when(head.version()).thenReturn(HttpClient.Version.HTTP_1_1);
        when(head.headers()).thenReturn(HttpHeaders.of(Map.of(), (name, value) -> true));
        java.net.http.HttpRequest sent = java.net.http.HttpRequest.newBuilder(MESSAGES)
                .POST(java.net.http.HttpRequest.BodyPublishers.ofString(body)).build();
        WireRecord wire = WireRecord.ofJdk(sent, body.getBytes(StandardCharsets.UTF_8), head)
                .withBody(reply.getBytes(StandardCharsets.UTF_8), false);
        return new SseMessagePost(new McpFlow.HttpResponse(status, Map.of(), reply, true), Optional.of(wire));
    }

    private static RawSseFrame frame(String text) {
        return new RawSseFrame(text, text.getBytes(StandardCharsets.UTF_8));
    }

    private static String text(byte[] bytes) {
        return new String(bytes, StandardCharsets.ISO_8859_1);
    }
}
