package com.mcpscanner.http;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.mcpscanner.http.evidence.AdmittedExchanges;
import com.mcpscanner.http.evidence.ReportedEvidence;
import com.mcpscanner.testutil.BurpEmptyResponse;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Set;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Predicate;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyList;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

class HandingOverHttpTest {

    private static final String SENTINEL = "X-Mcp-Scanner-Identity";

    private final List<HttpRequestResponse> handedOver = new CopyOnWriteArrayList<>();
    private final List<RuntimeException> unadmitted = new CopyOnWriteArrayList<>();
    private final Http delegate = mock(Http.class, withSettings().extraInterfaces(OutsideBurpSends.class));
    private Predicate<HttpRequest> answersLocally = request -> false;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @Test
    void everySingleSendOverloadHandsOverExactlyOneExchangePerReply() {
        HttpRequestResponse reply = exchange(request(), response("{\"result\":1}"));
        when(delegate.sendRequest(any(HttpRequest.class))).thenReturn(reply);
        when(delegate.sendRequest(any(HttpRequest.class), any(HttpMode.class))).thenReturn(reply);
        when(delegate.sendRequest(any(HttpRequest.class), any(HttpMode.class), any(String.class))).thenReturn(reply);
        when(delegate.sendRequest(any(HttpRequest.class), any(RequestOptions.class))).thenReturn(reply);
        Http http = handingOver();

        assertThat(http.sendRequest(request())).isSameAs(reply);
        assertThat(http.sendRequest(request(), HttpMode.AUTO)).isSameAs(reply);
        assertThat(http.sendRequest(request(), HttpMode.AUTO, "id")).isSameAs(reply);
        assertThat(http.sendRequest(request(), mock(RequestOptions.class))).isSameAs(reply);

        assertThat(handedOver).hasSize(4);
    }

    @Test
    void sendRequestsHandsOverOneExchangePerReply() {
        List<HttpRequestResponse> replies = List.of(exchange(request(), response("a")),
                exchange(request(), response("b")));
        when(delegate.sendRequests(anyList())).thenReturn(replies);
        when(delegate.sendRequests(anyList(), any(HttpMode.class))).thenReturn(replies);
        Http http = handingOver();

        assertThat(http.sendRequests(List.of(request(), request()))).isEqualTo(replies);
        assertThat(http.sendRequests(List.of(request(), request()), HttpMode.AUTO)).isEqualTo(replies);

        assertThat(handedOver).hasSize(4);
    }

    @Test
    void anExchangeSentOutsideBurpIsHandedOverOnceAndStillReportedBelow() {
        HttpRequestResponse outside = exchange(request(), response("streamed"));
        HandingOverHttp http = handingOver();

        http.sentOutsideBurp(outside);

        assertThat(handedOver).containsExactly(outside);
        verify((OutsideBurpSends) delegate).sentOutsideBurp(outside);
    }

    @Test
    void anExchangeTheLocalProxyAnswersIsNotHandedOver() {
        answersLocally = request -> true;
        HttpRequestResponse proxied = exchange(request(), response("proxied"));
        when(delegate.sendRequest(any(HttpRequest.class))).thenReturn(proxied);

        handingOver().sendRequest(request());

        assertThat(handedOver).isEmpty();
    }

    @Test
    void anEmptyReplyOrAMissingResponseIsNotHandedOver() {
        HttpRequestResponse empty = exchange(request(), BurpEmptyResponse.create());
        HttpRequestResponse unanswered = exchange(request(), null);
        when(delegate.sendRequest(any(HttpRequest.class))).thenReturn(empty).thenReturn(unanswered);
        Http http = handingOver();

        http.sendRequest(request());
        http.sendRequest(request());

        assertThat(handedOver).isEmpty();
    }

    @Test
    void anExchangeThatCannotBeAdmittedStillReachesTheCaller() {
        HttpResponse unreadable = mock(HttpResponse.class);
        when(unreadable.statusCode()).thenReturn((short) 200);
        when(unreadable.toByteArray()).thenThrow(new IllegalStateException("unreadable"));
        HttpRequestResponse reply = exchange(request(), unreadable);
        when(delegate.sendRequest(any(HttpRequest.class))).thenReturn(reply);

        assertThat(handingOver().sendRequest(request())).isSameAs(reply);

        assertThat(handedOver).isEmpty();
        assertThat(unadmitted).hasSize(1);
    }

    @Test
    void scannerSentinelsAreRemovedWhileCredentialsAndTheRealTargetAreKept() {
        HttpRequest sent = request().withAddedHeader(SENTINEL, "1");
        HttpResponse reply = HttpResponse.httpResponse(ByteArray.byteArray(("HTTP/1.1 200 OK\r\n" + SENTINEL
                + ": 1\r\nContent-Type: application/json\r\n\r\n{}").getBytes(StandardCharsets.ISO_8859_1)));
        HttpRequestResponse received = exchange(sent, reply);
        when(delegate.sendRequest(any(HttpRequest.class))).thenReturn(received);

        handingOver().sendRequest(sent);

        HttpRequestResponse submitted = handedOver.get(0);
        assertThat(submitted.request().hasHeader(SENTINEL)).isFalse();
        assertThat(submitted.request().headerValue("Authorization")).isEqualTo("Bearer secret");
        assertThat(submitted.response().hasHeader(SENTINEL)).isFalse();
        assertThat(submitted.response().bodyToString()).isEqualTo("{}");
        assertThat(submitted.request().httpService().host()).isEqualTo("mcp.example.test");
        assertThat(submitted.request().httpService().port()).isEqualTo(8443);
        assertThat(submitted.request().url()).isEqualTo("https://mcp.example.test:8443/mcp");
    }

    private HandingOverHttp handingOver() {
        return new HandingOverHttp(delegate, new AdmittedExchanges(handedOver::add,
                request -> answersLocally.test(request), new ReportedEvidence(Set.of(SENTINEL)), unadmitted::add));
    }

    private static HttpService target() {
        return HttpService.httpService("mcp.example.test", 8443, true);
    }

    private static HttpRequest request() {
        return HttpRequest.httpRequest(target(), ByteArray.byteArray(("POST /mcp HTTP/1.1\r\nHost: mcp.example.test\r\n"
                + "Authorization: Bearer secret\r\nContent-Length: 2\r\n\r\n{}").getBytes(StandardCharsets.ISO_8859_1)));
    }

    private static HttpResponse response(String body) {
        return HttpResponse.httpResponse(ByteArray.byteArray(("HTTP/1.1 200 OK\r\nContent-Length: " + body.length()
                + "\r\n\r\n" + body).getBytes(StandardCharsets.ISO_8859_1)));
    }

    private static HttpRequestResponse exchange(HttpRequest request, HttpResponse response) {
        return HttpRequestResponse.httpRequestResponse(request, response);
    }
}
