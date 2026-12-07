package com.mcpscanner.proxy;

import burp.api.montoya.core.ToolSource;
import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.mcpscanner.auth.NoAuthStrategy;
import com.mcpscanner.client.JdkProtocolHttpTransport;
import com.mcpscanner.client.McpScannerSession;
import com.mcpscanner.client.McpServerConfig;
import com.mcpscanner.client.ProtocolHttpTransport;
import com.mcpscanner.client.TransportType;
import com.mcpscanner.config.ClientIdentityProvider;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.proxy.EncodingMcpUpstream.Reply;
import com.mcpscanner.testutil.ImmutableHttpRequest;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class ProxyReplyOnTheWireTest {

    private static final String TOOLS_CALL =
            "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{}}}";
    private static final String BROWSER_ENCODINGS = "gzip, deflate, br";

    private final HttpClient http = HttpClient.newHttpClient();
    private final UpstreamRecording recording = UpstreamRecording.create();
    private final LoopbackSocket socket = new LoopbackSocket(Duration.ofSeconds(10));
    private EncodingMcpUpstream upstream;
    private McpScannerSession session;
    private SseProxyServer proxy;

    @BeforeEach
    void installMontoya() {
        MontoyaTestFactory.install();
    }

    @AfterEach
    void tearDown() {
        if (proxy != null) proxy.stop();
        if (session != null) session.disconnect();
        if (upstream != null) upstream.close();
    }

    @Test
    void aGzipAcceptingBurpToolGetsTheServersEventStreamReadableAndFixedLength() throws Exception {
        start(Reply.EVENT_STREAM, false);

        HttpResponse reply = throughRelay("/mcp");

        assertIdentityFramed(reply);
        assertThat(reply.headerValue("Content-Type")).startsWith("text/event-stream");
        assertThat(reply.bodyToString()).contains("data: " + EncodingMcpUpstream.answerTo("7"));
    }

    @Test
    void theProxysOwnErrorReplyToAGzipAcceptingBurpToolIsReadable() throws Exception {
        start(Reply.EVENT_STREAM, false);

        HttpResponse reply = throughRelay("/elsewhere");

        assertThat(reply.statusCode()).isEqualTo((short) 404);
        assertIdentityFramed(reply);
        assertThat(reply.bodyToString()).contains("request path does not match");
    }

    @Test
    void aGzipAcceptingScannerRequestGetsAReadableReply() throws Exception {
        start(Reply.EVENT_STREAM, false);

        HttpResponse reply = socket.exchange(proxy.service(), "POST", scannerRequest()).orElseThrow();

        assertIdentityFramed(reply);
        assertThat(reply.bodyToString()).isEqualTo(EncodingMcpUpstream.answerTo("7"));
    }

    @Test
    void theCallersAcceptEncodingNeverReachesTheServer() throws Exception {
        start(Reply.EVENT_STREAM, false);

        throughRelay("/mcp");
        socket.exchange(proxy.service(), "POST", scannerRequest());

        assertThat(upstream.acceptEncodingsReceived()).isEmpty();
    }

    @Test
    void aServerThatGzipsItsEventStreamUnaskedStillGivesTheBurpToolAReadableStream() throws Exception {
        start(Reply.EVENT_STREAM, true);

        HttpResponse reply = throughRelay("/mcp");

        assertIdentityFramed(reply);
        assertThat(reply.bodyToString()).contains("data: " + EncodingMcpUpstream.answerTo("7"));
    }

    @Test
    void aServerThatGzipsItsJsonUnaskedStillGivesTheBurpToolReadableJson() throws Exception {
        start(Reply.JSON, true);

        HttpResponse reply = throughRelay("/mcp");

        assertIdentityFramed(reply);
        assertThat(reply.bodyToString()).isEqualTo(EncodingMcpUpstream.answerTo("7"));
    }

    @Test
    void aBurpToolSeesTheServersStatusLineWithNoTrailingSpace() throws Exception {
        start(Reply.EVENT_STREAM, false);

        assertThat(statusLine(throughRelay("/mcp"))).isEqualTo("HTTP/1.1 200 OK");
    }

    @Test
    void theProxysOwnErrorCarriesTheStandardReasonPhraseAndNoTrailingSpace() throws Exception {
        start(Reply.EVENT_STREAM, false);

        assertThat(statusLine(throughRelay("/elsewhere"))).isEqualTo("HTTP/1.1 404 Not Found");
    }

    @Test
    void aScannerReplyCarriesAFullStatusLine() throws Exception {
        start(Reply.EVENT_STREAM, false);

        HttpResponse reply = socket.exchange(proxy.service(), "POST", scannerRequest()).orElseThrow();

        assertThat(statusLine(reply)).isEqualTo("HTTP/1.1 200 OK");
    }

    private void start(Reply reply, boolean gzipsUnasked) throws IOException {
        upstream = new EncodingMcpUpstream(reply, gzipsUnasked);
        session = new McpScannerSession(mock(HttpClient.class), upstreamTransport(), McpEventLog.noop(),
                () -> true, ClientIdentityProvider.defaults());
        session.connect(new McpServerConfig(upstream.endpoint(), TransportType.STREAMABLE_HTTP,
                new NoAuthStrategy()));
        proxy = TestSseProxies.builder(session).httpClient(http).recording(recording).build();
        proxy.start();
    }

    private ProtocolHttpTransport upstreamTransport() {
        return new ContentDecodingTransport(recording.captures().recording(new JdkProtocolHttpTransport(http)));
    }

    private HttpResponse throughRelay(String path) {
        HttpRequest repeaterItem = ImmutableHttpRequest.post(proxyUrl(path), callerHeaders(), TOOLS_CALL);
        return new Http1LoopbackRelay(mock(Http.class), socket)
                .relay(repeaterItem, proxy.service(), mock(ToolSource.class)).orElseThrow();
    }

    private byte[] scannerRequest() {
        StringBuilder head = new StringBuilder("POST /mcp HTTP/1.1\r\n");
        callerHeaders().forEach((name, value) -> head.append(name).append(": ").append(value).append("\r\n"));
        head.append("Content-Length: ").append(TOOLS_CALL.length()).append("\r\nConnection: close\r\n\r\n");
        return (head + TOOLS_CALL).getBytes(StandardCharsets.ISO_8859_1);
    }

    private Map<String, String> callerHeaders() {
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Host", "127.0.0.1:" + proxy.port());
        headers.put("Content-Type", "application/json");
        headers.put("Accept", "application/json, text/event-stream");
        headers.put("Accept-Encoding", BROWSER_ENCODINGS);
        headers.putAll(proxy.auditHeaders(Map.of()));
        return headers;
    }

    private String proxyUrl(String path) {
        return "http://127.0.0.1:" + proxy.port() + path;
    }

    private static String statusLine(HttpResponse reply) {
        String wire = new String(reply.toByteArray().getBytes(), StandardCharsets.ISO_8859_1);
        return wire.substring(0, wire.indexOf("\r\n"));
    }

    private static void assertIdentityFramed(HttpResponse reply) {
        assertThat(reply.hasHeader("Content-Encoding")).isFalse();
        assertThat(reply.hasHeader("Transfer-Encoding")).isFalse();
        assertThat(reply.headerValue("Content-Length")).isEqualTo(String.valueOf(reply.body().length()));
    }
}
