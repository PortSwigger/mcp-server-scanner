package com.mcpscanner.proxy;

import com.mcpscanner.auth.NoAuthStrategy;
import com.mcpscanner.client.McpScannerSession;
import com.mcpscanner.client.McpServerConfig;
import com.mcpscanner.client.ProtocolHttpRequest;
import com.mcpscanner.client.ProtocolHttpResponse;
import com.mcpscanner.client.TransportType;
import com.mcpscanner.config.ClientIdentityProvider;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.mcp.ScannerSentinels;
import com.mcpscanner.testutil.FakeMcpServer;
import com.mcpscanner.testutil.MontoyaTestFactory;
import com.mcpscanner.testutil.ProxyRequestStubs;
import com.mcpscanner.testutil.ScriptedProtocolTransport;
import fi.iki.elonen.NanoHTTPD;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class SseProxyRawStreamReplyTest {

    private static final String ENDPOINT = "https://upstream.test/mcp";
    private static final String TOOLS_CALL =
            "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{}}}";
    private static final String PING_EVENT = "id: 1\r\nevent: message\r\n"
            + "data: {\"jsonrpc\":\"2.0\",\"id\":\"srv-ping\",\"method\":\"ping\"}\r\n\r\n";
    private static final String LATER_EVENT = "id: 3\r\nevent: message\r\n"
            + "data: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/message\",\"params\":{}}\r\n\r\n";
    private static final String UPSTREAM_SESSION = "upstream-session";

    private final UpstreamRecording recording = UpstreamRecording.create();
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
    }

    @Test
    void aBurpToolRequestOnTheManagedSessionGetsTheServersEventStreamWithItsOwnId() throws Exception {
        ScriptedProtocolTransport sessionUpstream = new ScriptedProtocolTransport(request ->
                "tools/call".equals(FakeMcpServer.method(request)) ? streamed(request) : FakeMcpServer.respond(request));
        proxy = proxyOver(TransportType.STREAMABLE_HTTP, sessionUpstream, ScriptedProtocolTransport.fakeServer());

        NanoHTTPD.Response response = proxy.serve(toolsCall(fromBurpTool(proxy.auditHeaders(Map.of()))));

        assertThat(response.getStatus().getRequestStatus()).isEqualTo(200);
        assertThat(response.getMimeType()).isEqualTo("text/event-stream; charset=utf-8");
        assertThat(response.getHeader("X-Upstream")).isEqualTo("streamed");
        assertThat(body(response)).isEqualTo(PING_EVENT + "id: 2\r\nevent: message\r\n"
                + "data: {\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"content\":[]}}\r\n\r\n");
    }

    @Test
    void aBurpToolRequestForwardedAsPresentedGetsTheEventStreamAndThePingIsStillAnswered() throws Exception {
        ScriptedProtocolTransport upstream = new ScriptedProtocolTransport(request ->
                "tools/call".equals(FakeMcpServer.method(request)) ? streamed(request) : FakeMcpServer.respond(request));
        proxy = proxyOver(TransportType.MODERN_HTTP, ScriptedProtocolTransport.fakeServer(), upstream);

        NanoHTTPD.Response response = proxy.serve(toolsCall(fromBurpTool(ScannerSentinels.stripAuthOnly())));

        assertThat(response.getMimeType()).startsWith("text/event-stream");
        assertThat(body(response)).startsWith(PING_EVENT).contains("\"id\":9,\"result\"");
        assertThat(upstream.requests()).anyMatch(SseProxyRawStreamReplyTest::answersThePing);
    }

    @Test
    void aBurpToolSeesTheServersReasonPhrase() throws Exception {
        ScriptedProtocolTransport sessionUpstream = new ScriptedProtocolTransport(request ->
                "tools/call".equals(FakeMcpServer.method(request)) ? streamed(request) : FakeMcpServer.respond(request));
        proxy = proxyOver(TransportType.STREAMABLE_HTTP, sessionUpstream, ScriptedProtocolTransport.fakeServer());

        NanoHTTPD.Response response = proxy.serve(toolsCall(fromBurpTool(proxy.auditHeaders(Map.of()))));

        assertThat(response.getStatus().getDescription()).isEqualTo("200 OK");
    }

    @Test
    void aBurpToolReplyCarriesNoEvidenceTagAndLeavesTheScannersEvidenceAlone() throws Exception {
        ScriptedProtocolTransport sessionUpstream = new ScriptedProtocolTransport(request ->
                "tools/call".equals(FakeMcpServer.method(request)) ? streamed(request) : FakeMcpServer.respond(request));
        proxy = proxyOver(TransportType.STREAMABLE_HTTP, sessionUpstream, ScriptedProtocolTransport.fakeServer());
        recording.launchedBases().remember(TOOLS_CALL);
        int storedBefore = recording.store().size();

        NanoHTTPD.Response response = proxy.serve(toolsCall(fromBurpTool(proxy.auditHeaders(Map.of()))));

        assertThat(response.getHeader(ScannerSentinels.EXCHANGE_HEADER)).isNull();
        assertThat(recording.store().size()).isEqualTo(storedBefore);
        assertThat(recording.launchedBases().claimFirstSend(TOOLS_CALL)).isTrue();
    }

    @Test
    void scannerRepliesKeepTheirEvidenceTag() throws Exception {
        ScriptedProtocolTransport sessionUpstream = new ScriptedProtocolTransport(request ->
                "tools/call".equals(FakeMcpServer.method(request)) ? streamed(request) : FakeMcpServer.respond(request));
        proxy = proxyOver(TransportType.STREAMABLE_HTTP, sessionUpstream, ScriptedProtocolTransport.fakeServer());

        NanoHTTPD.Response response = proxy.serve(toolsCall(proxy.auditHeaders(Map.of())));

        assertThat(response.getHeader(ScannerSentinels.EXCHANGE_HEADER)).isNotNull();
    }

    @Test
    void scannerTrafficStillGetsTheUnwrappedReply() throws Exception {
        ScriptedProtocolTransport sessionUpstream = new ScriptedProtocolTransport(request ->
                "tools/call".equals(FakeMcpServer.method(request)) ? streamed(request) : FakeMcpServer.respond(request));
        proxy = proxyOver(TransportType.STREAMABLE_HTTP, sessionUpstream, ScriptedProtocolTransport.fakeServer());

        NanoHTTPD.Response response = proxy.serve(toolsCall(proxy.auditHeaders(Map.of())));

        assertThat(response.getMimeType()).isEqualTo("application/json");
        assertThat(body(response)).isEqualTo("{\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"content\":[]}}");
    }

    @Test
    void aBurpToolRequestAnsweredWithJsonGetsThatJsonUnchanged() throws Exception {
        proxy = proxyOver(TransportType.STREAMABLE_HTTP, ScriptedProtocolTransport.fakeServer(),
                ScriptedProtocolTransport.fakeServer());

        NanoHTTPD.Response response = proxy.serve(toolsCall(fromBurpTool(proxy.auditHeaders(Map.of()))));

        assertThat(response.getMimeType()).isEqualTo("application/json");
        assertThat(McpObjectMapper.INSTANCE.readTree(body(response)).path("id").asInt()).isEqualTo(9);
    }

    @Test
    void theRawReplySentinelNeverReachesTheServer() throws Exception {
        ScriptedProtocolTransport sessionUpstream = ScriptedProtocolTransport.fakeServer();
        proxy = proxyOver(TransportType.STREAMABLE_HTTP, sessionUpstream, ScriptedProtocolTransport.fakeServer());

        proxy.serve(toolsCall(fromBurpTool(proxy.auditHeaders(Map.of()))));

        assertThat(sessionUpstream.requests()).allSatisfy(sent -> assertThat(sent.headers().keySet())
                .noneMatch(ScannerSentinels.RAW_REPLY_HEADER::equalsIgnoreCase));
    }

    @Test
    void theRelayedStreamEndsWithTheAnsweringEvent() throws Exception {
        ScriptedProtocolTransport upstream = new ScriptedProtocolTransport(request ->
                "tools/call".equals(FakeMcpServer.method(request))
                        ? streamed(request, answerTo(request) + LATER_EVENT + "id: 4\r\ndata: {\"partial")
                        : FakeMcpServer.respond(request));
        proxy = proxyOver(TransportType.MODERN_HTTP, ScriptedProtocolTransport.fakeServer(), upstream);

        NanoHTTPD.Response response = proxy.serve(toolsCall(fromBurpTool(ScannerSentinels.stripAuthOnly())));

        assertThat(body(response)).isEqualTo(PING_EVENT + "id: 2\r\nevent: message\r\n"
                + "data: {\"jsonrpc\":\"2.0\",\"id\":9,\"result\":{\"content\":[]}}\r\n\r\n");
    }

    @Test
    void theCallersIdIsRestoredWhenTheAnswerSpansSeveralDataLines() throws Exception {
        ScriptedProtocolTransport upstream = new ScriptedProtocolTransport(request ->
                "tools/call".equals(FakeMcpServer.method(request))
                        ? streamed(request, "event: message\ndata: {\"jsonrpc\":\"2.0\",\ndata: \"id\":"
                                + idOf(request.body()) + ",\ndata: \"result\":{}}\n\n")
                        : FakeMcpServer.respond(request));
        proxy = proxyOver(TransportType.MODERN_HTTP, ScriptedProtocolTransport.fakeServer(), upstream);

        NanoHTTPD.Response response = proxy.serve(toolsCall(fromBurpTool(ScannerSentinels.stripAuthOnly())));

        assertThat(body(response)).isEqualTo(
                "event: message\ndata: {\"jsonrpc\":\"2.0\",\ndata: \"id\":9,\ndata: \"result\":{}}\n\n");
    }

    @Test
    void aBurpToolSeesTheServersSessionIdHeader() throws Exception {
        ScriptedProtocolTransport sessionUpstream = new ScriptedProtocolTransport(request ->
                "tools/call".equals(FakeMcpServer.method(request)) ? streamed(request) : FakeMcpServer.respond(request));
        proxy = proxyOver(TransportType.STREAMABLE_HTTP, sessionUpstream, ScriptedProtocolTransport.fakeServer());

        NanoHTTPD.Response response = proxy.serve(toolsCall(fromBurpTool(proxy.auditHeaders(Map.of()))));

        assertThat(response.getHeader("Mcp-Session-Id")).isEqualTo(UPSTREAM_SESSION);
    }

    @Test
    void aBurpToolSeesTheServersSessionIdHeaderOnAJsonReplyToo() throws Exception {
        ScriptedProtocolTransport sessionUpstream = new ScriptedProtocolTransport(request ->
                "tools/call".equals(FakeMcpServer.method(request))
                        ? FakeMcpServer.exchange(request, 200, Map.of("Content-Type", List.of("application/json"),
                                "Mcp-Session-Id", List.of(UPSTREAM_SESSION)), "{\"jsonrpc\":\"2.0\",\"id\":" + idOf(request.body()) + ",\"result\":{}}")
                        : FakeMcpServer.respond(request));
        proxy = proxyOver(TransportType.STREAMABLE_HTTP, sessionUpstream, ScriptedProtocolTransport.fakeServer());

        NanoHTTPD.Response response = proxy.serve(toolsCall(fromBurpTool(proxy.auditHeaders(Map.of()))));

        assertThat(response.getMimeType()).isEqualTo("application/json");
        assertThat(response.getHeader("Mcp-Session-Id")).isEqualTo(UPSTREAM_SESSION);
        assertThat(response.getStatus().getDescription()).isEqualTo("200 OK");
    }

    @Test
    void scannerTrafficStillDoesNotSeeTheSessionIdHeader() throws Exception {
        ScriptedProtocolTransport sessionUpstream = new ScriptedProtocolTransport(request ->
                "tools/call".equals(FakeMcpServer.method(request)) ? streamed(request) : FakeMcpServer.respond(request));
        proxy = proxyOver(TransportType.STREAMABLE_HTTP, sessionUpstream, ScriptedProtocolTransport.fakeServer());

        NanoHTTPD.Response response = proxy.serve(toolsCall(proxy.auditHeaders(Map.of())));

        assertThat(response.getHeader("Mcp-Session-Id")).isNull();
    }

    private static String answerTo(ProtocolHttpRequest request) {
        return PING_EVENT + "id: 2\r\nevent: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":" + idOf(request.body())
                + ",\"result\":{\"content\":[]}}\r\n\r\n";
    }

    private static ProtocolHttpResponse streamed(ProtocolHttpRequest request, String events) {
        return FakeMcpServer.exchange(request, 200, Map.of("Content-Type", List.of("text/event-stream; charset=utf-8"),
                "X-Upstream", List.of("streamed"), "Mcp-Session-Id", List.of(UPSTREAM_SESSION)), events);
    }

    private static ProtocolHttpResponse streamed(ProtocolHttpRequest request) {
        return streamed(request, answerTo(request));
    }

    private static boolean answersThePing(ProtocolHttpRequest sent) {
        return sent.hasBody() && sent.body().contains("\"srv-ping\"") && sent.body().contains("\"result\"");
    }

    private SseProxyServer proxyOver(TransportType transport, ScriptedProtocolTransport sessionUpstream,
                                     ScriptedProtocolTransport proxyUpstream) {
        session = new McpScannerSession(mock(HttpClient.class), recording.captures().recording(sessionUpstream),
                McpEventLog.noop(), () -> true, ClientIdentityProvider.defaults());
        session.connect(new McpServerConfig(ENDPOINT, transport, new NoAuthStrategy()));
        return TestSseProxies.builder(session).httpClient(mock(HttpClient.class)).recording(recording)
                .upstreamTransport(proxyUpstream).build();
    }

    private static Map<String, String> fromBurpTool(Map<String, String> headers) {
        Map<String, String> marked = new HashMap<>(headers);
        marked.put(ScannerSentinels.RAW_REPLY_HEADER, ScannerSentinels.SENTINEL_VALUE);
        return marked;
    }

    private static NanoHTTPD.IHTTPSession toolsCall(Map<String, String> headers) {
        NanoHTTPD.IHTTPSession request = mock(NanoHTTPD.IHTTPSession.class);
        when(request.getMethod()).thenReturn(NanoHTTPD.Method.POST);
        when(request.getUri()).thenReturn("/mcp");
        ProxyRequestStubs.stubBody(request, headers, TOOLS_CALL);
        return request;
    }

    private static String body(NanoHTTPD.Response response) throws IOException {
        return new String(response.getData().readAllBytes(), StandardCharsets.UTF_8);
    }

    private static String idOf(String body) {
        try {
            return McpObjectMapper.INSTANCE.readTree(body).path("id").toString();
        } catch (IOException invalid) {
            throw new IllegalStateException(invalid);
        }
    }
}
