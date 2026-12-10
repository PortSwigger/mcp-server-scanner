package com.mcpscanner.checks.registry;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.api.RecordingChecks;
import com.mcpscanner.checks.api.RequestCheck;
import com.mcpscanner.checks.shared.scancontext.CurrentScan;
import com.mcpscanner.checks.shared.scancontext.ScanContext;
import com.mcpscanner.client.ProtocolHttpRequest;
import com.mcpscanner.client.ProtocolHttpResponse;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.ScannerSentinels;
import com.mcpscanner.testutil.FakeMcpServer;
import com.mcpscanner.testutil.ImmutableHttpRequest;
import com.mcpscanner.testutil.SendOnlyBurpHttp;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class UnansweredInvocationsTest {

    private final McpEventLog eventLog = new McpEventLog(null);
    private final AtomicInteger unanswered = new AtomicInteger();
    private HttpRequestResponse base;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
        base = new ScriptedProbeHttp(UnansweredInvocationsTest::ok)
                .sendRequest(ImmutableHttpRequest.post("https://mcp.test/mcp", Map.of(), "{}"));
    }

    @Test
    void countsAnInvocationOnceWhenTheProxyGotNoReplyFromTheServerForItsProbes() {
        runInScan(new ScriptedProbeHttp(UnansweredInvocationsTest::unansweredByServer));

        assertThat(unanswered).hasValue(1);
    }

    @Test
    void countsAnInvocationWhoseProbeBurpLeftWithoutAResponse() {
        runInScan(new SendOnlyBurpHttp() {
            @Override
            public HttpRequestResponse sendRequest(HttpRequest request, RequestOptions requestOptions) {
                return HttpRequestResponse.httpRequestResponse(request, null);
            }

            @Override
            public HttpRequestResponse sendRequest(HttpRequest request) {
                return sendRequest(request, (RequestOptions) null);
            }
        });

        assertThat(unanswered).hasValue(1);
    }

    @Test
    void countsAnInvocationWhoseBaseTheServerNeverAnswered() {
        base = new ScriptedProbeHttp(UnansweredInvocationsTest::unansweredByServer)
                .sendRequest(ImmutableHttpRequest.post("https://mcp.test/mcp", Map.of(), "{}"));

        runInScan(new ScriptedProbeHttp(UnansweredInvocationsTest::ok));

        assertThat(unanswered).hasValue(1);
    }

    @Test
    void neverCountsAnInvocationTheServerAnswered() {
        runInScan(new ScriptedProbeHttp(UnansweredInvocationsTest::ok));

        assertThat(unanswered).hasValue(0);
    }

    @Test
    void neverCountsAnErrorTheServerItselfReturned() {
        runInScan(new ScriptedProbeHttp(request -> FakeMcpServer.exchange(request, 502, Map.of(), "{}")));

        assertThat(unanswered).hasValue(0);
    }

    private void runInScan(Http target) {
        RequestCheckAdapter adapter = new RequestCheckAdapter(AdapterFixtures.settingsAllowing(true), eventLog,
                new TwoProbes());
        ScanContext scan = new ScanContext(1, () -> false, unanswered::incrementAndGet);
        CurrentScan.within(Optional.of(scan), () -> adapter.doCheck(base, null, target));
    }

    private static ProtocolHttpResponse ok(ProtocolHttpRequest request) {
        return FakeMcpServer.exchange(request, 200, Map.of(), "{}");
    }

    private static ProtocolHttpResponse unansweredByServer(ProtocolHttpRequest request) {
        return FakeMcpServer.exchange(request, 502,
                Map.of(ScannerSentinels.NO_UPSTREAM_REPLY_HEADER, List.of(ScannerSentinels.SENTINEL_VALUE)),
                "{\"error\":\"MCP request failed: No response\"}");
    }

    private static final class TwoProbes implements RequestCheck {

        @Override
        public CheckDescriptor descriptor() {
            return RecordingChecks.descriptorFor("prober", CheckKind.REQUEST);
        }

        @Override
        public List<AuditIssue> audit(HttpRequestResponse base, Http http) {
            http.sendRequest(base.request());
            http.sendRequest(base.request());
            return List.of();
        }
    }
}
