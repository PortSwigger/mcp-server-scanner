package com.mcpscanner.proxy;

import burp.api.montoya.logging.Logging;
import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.client.BurpStreamingResponseException;
import com.mcpscanner.client.McpScannerSession;
import com.mcpscanner.client.TransportType;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.mcp.ScannerSentinels;
import com.mcpscanner.testutil.ProxyRequestStubs;
import fi.iki.elonen.NanoHTTPD;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;

import java.io.IOException;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@ExtendWith(MockitoExtension.class)
class ProxyErrorJsonTest {

    private static final String HOSTILE_MESSAGE = "upstream said \"no\" \\ then\nnewline";
    private static final String REQUEST = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}";

    @Mock private McpScannerSession scannerSession;
    @Mock private Logging logging;

    @BeforeEach
    void stubEventLog() {
        lenient().when(scannerSession.eventLog()).thenReturn(new McpEventLog(logging));
    }

    @Test
    @SuppressWarnings("unchecked")
    void httpForwardFailureMessageIsEscapedIntoValidJson() throws Exception {
        HttpClient httpClient = mock(HttpClient.class);
        when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenThrow(new IOException(HOSTILE_MESSAGE));
        when(scannerSession.resolvedEndpoint()).thenReturn("http://upstream/mcp");
        when(scannerSession.transportType()).thenReturn(TransportType.STREAMABLE_HTTP);
        SseProxyServer proxy = TestSseProxies.builder(scannerSession).httpClient(httpClient).build();
        try {
            NanoHTTPD.Response response = proxy.serve(request("/mcp", ScannerSentinels.stripAuthOnly()));

            assertThat(response.getStatus().getRequestStatus()).isEqualTo(502);
            assertThat(errorField(response)).startsWith("Proxy error: ").contains(HOSTILE_MESSAGE);
        } finally {
            proxy.stop();
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void noResponseThroughBurpFailuresAreReportedToTheConnectionLossWatch() throws Exception {
        HttpClient httpClient = mock(HttpClient.class);
        when(httpClient.send(any(HttpRequest.class), any(HttpResponse.BodyHandler.class)))
                .thenThrow(new IOException("No response from http://127.0.0.1:8651/mcp through Burp: the connection"
                        + " or TLS handshake failed, or no complete reply arrived within 30 s"));
        when(scannerSession.resolvedEndpoint()).thenReturn("http://upstream/mcp");
        when(scannerSession.transportType()).thenReturn(TransportType.STREAMABLE_HTTP);
        java.util.concurrent.atomic.AtomicInteger losses = new java.util.concurrent.atomic.AtomicInteger();
        SseProxyServer proxy = TestSseProxies.builder(scannerSession).httpClient(httpClient)
                .connectionLossWatch(new com.mcpscanner.client.ConnectionLossWatch(2,
                        java.time.Duration.ofSeconds(60), java.time.Clock.systemUTC(),
                        () -> com.mcpscanner.client.PingOutcome.SESSION_REFUSED, 1, () -> { }, Runnable::run,
                        losses::incrementAndGet)).build();
        try {
            proxy.serve(request("/mcp", ScannerSentinels.stripAuthOnly()));
            assertThat(losses.get()).isZero();

            proxy.serve(request("/mcp", ScannerSentinels.stripAuthOnly()));

            assertThat(losses.get()).isEqualTo(1);
        } finally {
            proxy.stop();
        }
    }

    @Test
    void marksAForwardTheServerNeverAnsweredSoTheCheckCanCountIt() throws Exception {
        when(scannerSession.resolvedEndpoint()).thenReturn("http://upstream/mcp");
        when(scannerSession.transportType()).thenReturn(TransportType.STREAMABLE_HTTP);
        SseProxyServer proxy = TestSseProxies.builder(scannerSession)
                .upstreamTransport((request, timeout) -> {
                    throw new IOException("No response from http://upstream/mcp through Burp");
                }).build();
        try {
            NanoHTTPD.Response response = proxy.serve(request("/mcp", ScannerSentinels.stripAuthOnly()));

            assertThat(response.getStatus().getRequestStatus()).isEqualTo(502);
            assertThat(response.getHeader(ScannerSentinels.NO_UPSTREAM_REPLY_HEADER))
                    .isEqualTo(ScannerSentinels.SENTINEL_VALUE);
        } finally {
            proxy.stop();
        }
    }

    @Test
    void leavesUnmarkedAStreamedReplyBurpRefused() throws Exception {
        when(scannerSession.resolvedEndpoint()).thenReturn("http://upstream/mcp");
        when(scannerSession.transportType()).thenReturn(TransportType.STREAMABLE_HTTP);
        SseProxyServer proxy = TestSseProxies.builder(scannerSession)
                .upstreamTransport((request, timeout) -> {
                    throw new BurpStreamingResponseException(request.uri());
                }).build();
        try {
            NanoHTTPD.Response response = proxy.serve(request("/mcp", ScannerSentinels.stripAuthOnly()));

            assertThat(response.getHeader(ScannerSentinels.NO_UPSTREAM_REPLY_HEADER)).isNull();
        } finally {
            proxy.stop();
        }
    }

    @Test
    void aStreamedReplyBurpRefusedIsNeitherCountedAsAForwardFailureNorWarnedAbout() throws Exception {
        McpEventLog eventLog = new McpEventLog(logging);
        when(scannerSession.eventLog()).thenReturn(eventLog);
        when(scannerSession.resolvedEndpoint()).thenReturn("http://upstream/mcp");
        when(scannerSession.transportType()).thenReturn(TransportType.STREAMABLE_HTTP);
        java.util.concurrent.atomic.AtomicInteger pings = new java.util.concurrent.atomic.AtomicInteger();
        SseProxyServer proxy = TestSseProxies.builder(scannerSession)
                .upstreamTransport((request, timeout) -> {
                    throw new BurpStreamingResponseException(request.uri());
                })
                .connectionLossWatch(new com.mcpscanner.client.ConnectionLossWatch(1,
                        java.time.Duration.ofSeconds(60), java.time.Clock.systemUTC(), () -> {
                            pings.incrementAndGet();
                            return com.mcpscanner.client.PingOutcome.INCONCLUSIVE;
                        }, 1, () -> { }, Runnable::run, () -> { })).build();
        try {
            NanoHTTPD.Response response = proxy.serve(request("/mcp", ScannerSentinels.stripAuthOnly()));

            assertThat(response.getStatus().getRequestStatus()).isEqualTo(502);
            assertThat(pings.get()).isZero();
            assertThat(eventLog.snapshot()).noneMatch(entry -> entry.level() == McpEventLog.Level.WARN);
        } finally {
            proxy.stop();
        }
    }

    @Test
    void sseForwardFailureMessageIsEscapedIntoValidJson() throws Exception {
        SseScanSession managed = mock(SseScanSession.class);
        when(managed.forwardRequest(anyString(), anyMap())).thenThrow(new IOException(HOSTILE_MESSAGE));
        when(scannerSession.resolvedEndpoint()).thenReturn("http://upstream/sse");
        when(scannerSession.transportType()).thenReturn(TransportType.SSE);
        SseProxyServer proxy = TestSseProxies.builder(scannerSession).managedSessions(managed).build();
        try {
            NanoHTTPD.Response response = proxy.serve(request("/sse", proxy.auditHeaders(Map.of())));

            assertThat(response.getStatus().getRequestStatus()).isEqualTo(502);
            assertThat(errorField(response)).isEqualTo("SSE proxy error: " + HOSTILE_MESSAGE);
        } finally {
            proxy.stop();
        }
    }

    @Test
    void aProbeTheProxyCannotBuildFromBurpsFuzzedHeadersIsLoggedAtDebugAndIsNoConnectionLoss() throws Exception {
        McpEventLog eventLog = new McpEventLog(logging);
        when(scannerSession.eventLog()).thenReturn(eventLog);
        SseScanSession managed = mock(SseScanSession.class);
        when(managed.forwardRequest(anyString(), anyMap()))
                .thenThrow(new IllegalArgumentException("invalid header value: \"..\\..\\windows\""));
        when(scannerSession.resolvedEndpoint()).thenReturn("http://upstream/sse");
        when(scannerSession.transportType()).thenReturn(TransportType.SSE);
        java.util.concurrent.atomic.AtomicInteger losses = new java.util.concurrent.atomic.AtomicInteger();
        SseProxyServer proxy = TestSseProxies.builder(scannerSession).managedSessions(managed)
                .connectionLossWatch(new com.mcpscanner.client.ConnectionLossWatch(2,
                        java.time.Duration.ofSeconds(60), java.time.Clock.systemUTC(),
                        () -> com.mcpscanner.client.PingOutcome.SESSION_REFUSED, 1, () -> { }, Runnable::run,
                        losses::incrementAndGet)).build();
        try {
            proxy.serve(request("/sse", proxy.auditHeaders(Map.of())));
            NanoHTTPD.Response response = proxy.serve(request("/sse", proxy.auditHeaders(Map.of())));

            assertThat(response.getStatus().getRequestStatus()).isEqualTo(502);
            assertThat(errorField(response)).startsWith("SSE proxy error: invalid header value");
            assertThat(eventLog.snapshot()).extracting(McpEventLog.LogEntry::level)
                    .doesNotContain(McpEventLog.Level.WARN, McpEventLog.Level.ERROR);
            assertThat(eventLog.snapshot()).filteredOn(entry -> entry.level() == McpEventLog.Level.DEBUG)
                    .extracting(McpEventLog.LogEntry::message).hasSize(2)
                    .allMatch(message -> message.startsWith("SSE proxy refused a probe: invalid header value"));
            assertThat(losses.get()).isZero();
        } finally {
            proxy.stop();
        }
    }

    @Test
    void rejectedRequestReasonIsValidJson() throws Exception {
        when(scannerSession.resolvedEndpoint()).thenReturn("http://upstream/mcp");
        SseProxyServer proxy = TestSseProxies.builder(scannerSession).build();
        NanoHTTPD.IHTTPSession get = request("/mcp", Map.of());
        when(get.getMethod()).thenReturn(NanoHTTPD.Method.GET);
        try {
            assertThat(errorField(proxy.serve(get))).isEqualTo("method GET not allowed");
        } finally {
            proxy.stop();
        }
    }

    private static NanoHTTPD.IHTTPSession request(String path, Map<String, String> headers) throws Exception {
        NanoHTTPD.IHTTPSession session = mock(NanoHTTPD.IHTTPSession.class);
        lenient().when(session.getMethod()).thenReturn(NanoHTTPD.Method.POST);
        lenient().when(session.getUri()).thenReturn(path);
        ProxyRequestStubs.stubBody(session, headers, REQUEST);
        return session;
    }

    private static String errorField(NanoHTTPD.Response response) throws IOException {
        String body = new String(response.getData().readAllBytes(), StandardCharsets.UTF_8);
        JsonNode json = McpObjectMapper.INSTANCE.readTree(body);
        return json.get("error").asText();
    }
}
