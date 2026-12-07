package com.mcpscanner.proxy;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.client.ConnectedEndpoint;
import com.mcpscanner.client.McpScannerSession;
import com.mcpscanner.client.TransportType;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.ScannerSentinels;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.util.Optional;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class LocalAnswersTest {

    private static final String ENDPOINT = "https://mcp.example.com/mcp";

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @Test
    void aRequestTheProxyRoutingAnswersLocallyIsLocal() {
        assertThat(localAnswers(TransportType.SSE).test(HttpRequest.httpRequestFromUrl(ENDPOINT)
                .withAddedHeader(ScannerSentinels.VIA_PROXY_HEADER, ScannerSentinels.SENTINEL_VALUE))).isTrue();
    }

    @Test
    void aRequestAlreadyRedirectedToTheLocalProxyIsLocal() {
        assertThat(localAnswers(null).test(HttpRequest.httpRequestFromUrl("http://127.0.0.1:41234/mcp"))).isTrue();
    }

    @Test
    void aRequestToTheTargetThatGoesUpstreamIsNotLocal() {
        assertThat(localAnswers(null).test(HttpRequest.httpRequestFromUrl(ENDPOINT))).isFalse();
    }

    @Test
    void aTargetRequestIsNotLocalWhileTheProxyIsNotListening() {
        LocalAnswers answers = localAnswers(null, Optional::empty);

        assertThat(answers.test(HttpRequest.httpRequestFromUrl(ENDPOINT))).isFalse();
    }

    @Test
    void anUnstartedProxyHasNoListeningService() {
        SseProxyServer unstarted = proxy();

        assertThat(unstarted.listeningService()).isEmpty();
    }

    @Test
    void aStartedProxyListensOnItsLoopbackPort() throws IOException {
        SseProxyServer started = proxy();
        started.start();
        try {
            assertThat(started.listeningService()).hasValueSatisfying(service -> {
                assertThat(service.host()).isEqualTo("127.0.0.1");
                assertThat(service.port()).isEqualTo(started.port()).isPositive();
            });
        } finally {
            started.stop();
        }
    }

    private static SseProxyServer proxy() {
        McpScannerSession session = mock(McpScannerSession.class);
        when(session.eventLog()).thenReturn(McpEventLog.noop());
        return TestSseProxies.builder(session).build();
    }

    private static LocalAnswers localAnswers(TransportType transport) {
        return localAnswers(transport, () -> Optional.of(HttpService.httpService("127.0.0.1", 41234, false)));
    }

    private static LocalAnswers localAnswers(TransportType transport, Supplier<Optional<HttpService>> proxy) {
        return new LocalAnswers(new ProxyRouting(new ConnectedEndpoint() {
            @Override
            public TransportType transportType() {
                return transport;
            }

            @Override
            public String resolvedEndpoint() {
                return ENDPOINT;
            }
        }), proxy);
    }
}
