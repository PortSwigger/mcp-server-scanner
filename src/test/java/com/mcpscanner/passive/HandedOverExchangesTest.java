package com.mcpscanner.passive;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class HandedOverExchangesTest {

    private final HandedOverExchanges handedOver = new HandedOverExchanges(100);

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @Test
    void theSameExchangeIsHandedOverOnlyTheFirstTime() {
        assertThat(handedOver.firstHandOver(call(7, "/mcp", "s-1", "No note matches probe"))).isTrue();

        assertThat(handedOver.firstHandOver(call(7, "/mcp", "s-1", "No note matches probe"))).isFalse();
    }

    @Test
    void anExchangeDifferingOnlyInItsJsonRpcIdSessionDateAndLengthIsARepeat() {
        handedOver.firstHandOver(call(7, "/mcp", "s-1", "No note matches probe"));

        assertThat(handedOver.firstHandOver(call(1234, "/mcp", "s-2", "No note matches probe"))).isFalse();
    }

    @Test
    void aStringJsonRpcIdIsIgnoredLikeANumericOne() {
        handedOver.firstHandOver(exchange("/mcp", "s-1", "\"a-1\"", "No note matches probe"));

        assertThat(handedOver.firstHandOver(exchange("/mcp", "s-2", "\"b-22\"", "No note matches probe"))).isFalse();
    }

    @Test
    void aReplyWithOtherContentIsHandedOver() {
        handedOver.firstHandOver(call(7, "/mcp", "s-1", "No note matches probe"));

        assertThat(handedOver.firstHandOver(call(8, "/mcp", "s-1", "Contact admin@example.com"))).isTrue();
    }

    @Test
    void aRequestToAnotherUrlIsHandedOver() {
        handedOver.firstHandOver(call(7, "/mcp", "s-1", "No note matches probe"));

        assertThat(handedOver.firstHandOver(call(7, "/mcp?session=abc", "s-1", "No note matches probe"))).isTrue();
    }

    @Test
    void aReplyWhoseOtherIdsDifferIsHandedOver() {
        handedOver.firstHandOver(call(7, "/mcp", "s-1", "{\\\"id\\\":41}"));

        assertThat(handedOver.firstHandOver(call(7, "/mcp", "s-1", "{\\\"id\\\":42}"))).isTrue();
        assertThat(handedOver.firstHandOver(exchange("/mcp", "s-1", "7", "\",\"id\":70,\""))).isTrue();
    }

    @Test
    void theOldestRememberedExchangeIsForgottenOnceTheMemoryIsFull() {
        HandedOverExchanges small = new HandedOverExchanges(2);
        small.firstHandOver(call(1, "/mcp", "s", "first"));
        small.firstHandOver(call(2, "/mcp", "s", "second"));
        small.firstHandOver(call(3, "/mcp", "s", "third"));

        assertThat(small.firstHandOver(call(4, "/mcp", "s", "third"))).isFalse();
        assertThat(small.firstHandOver(call(5, "/mcp", "s", "first"))).isTrue();
    }

    @Test
    void anExchangeWithoutARequestOrReplyIsAlwaysHandedOver() {
        HttpRequestResponse incomplete = mock(HttpRequestResponse.class);

        assertThat(handedOver.firstHandOver(incomplete)).isTrue();
        assertThat(handedOver.firstHandOver(incomplete)).isTrue();
    }

    static HttpRequestResponse call(int id, String path, String session, String text) {
        return exchange(path, session, String.valueOf(id), text);
    }

    private static HttpRequestResponse exchange(String path, String session, String id, String text) {
        String requestBody = "{\"jsonrpc\":\"2.0\",\"id\":" + id
                + ",\"method\":\"tools/call\",\"params\":{\"name\":\"find_note\",\"arguments\":{\"q\":\"x\"}}}";
        String responseBody = "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":{\"content\":[{\"type\":\"text\","
                + "\"text\":\"" + text + "\"}]}}";
        HttpRequest request = HttpRequest.httpRequest(HttpService.httpService("127.0.0.1", 8220, false),
                ByteArray.byteArray("POST " + path + " HTTP/1.1\r\nHost: 127.0.0.1:8220\r\nContent-Type: "
                        + "application/json\r\nMcp-Session-Id: " + session + "\r\nContent-Length: "
                        + requestBody.length() + "\r\n\r\n" + requestBody));
        HttpResponse response = HttpResponse.httpResponse(ByteArray.byteArray("HTTP/1.1 200 OK\r\ndate: Thu, 10 Dec "
                + "2026 02:0" + id.length() + ":00 GMT\r\nContent-Type: application/json\r\ncontent-length: "
                + responseBody.length() + "\r\n\r\n" + responseBody));
        return HttpRequestResponse.httpRequestResponse(request, response);
    }
}
