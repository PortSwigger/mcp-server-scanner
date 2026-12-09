package com.mcpscanner.checks.registry;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.api.RecordingChecks;
import com.mcpscanner.checks.api.RequestCheck;
import com.mcpscanner.checks.shared.oauth.OAuthHttp;
import com.mcpscanner.checks.shared.scancontext.CurrentScan;
import com.mcpscanner.checks.shared.scancontext.ScanContext;
import com.mcpscanner.client.ProtocolHttpRequest;
import com.mcpscanner.client.ProtocolHttpResponse;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.testutil.FakeMcpServer;
import com.mcpscanner.testutil.ImmutableHttpRequest;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;

class CancelledScanSendsTest {

    private static final int PROBES = 5;
    private static final URI REVOCATION = URI.create("https://auth.test/revoke");

    private final McpEventLog eventLog = new McpEventLog(null);
    private final AtomicBoolean cancelled = new AtomicBoolean();
    private final List<String> received = new CopyOnWriteArrayList<>();
    private HttpRequestResponse base;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
        base = new ScriptedProbeHttp(CancelledScanSendsTest::ok)
                .sendRequest(ImmutableHttpRequest.post("https://mcp.test/mcp", Map.of(), "{}"));
    }

    @Test
    void anInFlightInvocationSendsNothingMoreOnceItsScanIsCancelled() {
        ScriptedProbeHttp target = new ScriptedProbeHttp(this::cancellingOnFirstProbe);

        runInScan(new ProbingCheck(false), target);

        assertThat(target.sent()).isEqualTo(1);
    }

    @Test
    void anInvocationThatSwallowsTheRefusalStillSendsNothingMore() {
        ScriptedProbeHttp target = new ScriptedProbeHttp(this::cancellingOnFirstProbe);

        runInScan(new ProbingCheck(true), target);

        assertThat(target.sent()).isEqualTo(1);
    }

    @Test
    void anInvocationStoppedByCancelSaysWhy() {
        runInScan(new ProbingCheck(false), new ScriptedProbeHttp(this::cancellingOnFirstProbe));

        assertThat(eventLog.snapshot()).extracting(McpEventLog.LogEntry::message)
                .anyMatch(line -> line.startsWith("Scan check: prober — ") && line.contains("(scan cancelled"))
                .noneMatch(line -> line.contains(" threw "));
    }

    @Test
    void oauthCleanupStillReachesTheServerAfterCancel() {
        ScriptedProbeHttp target = new ScriptedProbeHttp(this::cancellingOnFirstProbe);

        runInScan(new RevokingCheck(), target);

        assertThat(received).containsExactly("/mcp", REVOCATION.getPath());
    }

    @Test
    void sendsOutsideACancelledScanAreNotRefused() {
        ScriptedProbeHttp target = new ScriptedProbeHttp(CancelledScanSendsTest::ok);
        cancelled.set(true);

        new RequestCheckAdapter(AdapterFixtures.settingsAllowing(true), eventLog, new ProbingCheck(false))
                .doCheck(base, null, target);

        assertThat(target.sent()).isEqualTo(PROBES);
    }

    private void runInScan(RequestCheck check, Http target) {
        RequestCheckAdapter adapter = new RequestCheckAdapter(AdapterFixtures.settingsAllowing(true), eventLog, check);
        CurrentScan.within(Optional.of(new ScanContext(1, cancelled::get)), () -> adapter.doCheck(base, null, target));
    }

    private ProtocolHttpResponse cancellingOnFirstProbe(ProtocolHttpRequest request) {
        received.add(request.uri().getPath());
        cancelled.set(true);
        return ok(request);
    }

    private static ProtocolHttpResponse ok(ProtocolHttpRequest request) {
        return FakeMcpServer.exchange(request, 200, Map.of(), "{}");
    }

    private static final class ProbingCheck implements RequestCheck {

        private final boolean swallowsFailures;

        ProbingCheck(boolean swallowsFailures) {
            this.swallowsFailures = swallowsFailures;
        }

        @Override
        public CheckDescriptor descriptor() {
            return RecordingChecks.descriptorFor("prober", CheckKind.REQUEST);
        }

        @Override
        public List<AuditIssue> audit(HttpRequestResponse base, Http http) {
            for (int probe = 0; probe < PROBES; probe++) {
                send(base, http);
            }
            return List.of();
        }

        private void send(HttpRequestResponse base, Http http) {
            try {
                http.sendRequest(base.request());
            } catch (RuntimeException failure) {
                if (!swallowsFailures) {
                    throw failure;
                }
            }
        }
    }

    private static final class RevokingCheck implements RequestCheck {

        @Override
        public CheckDescriptor descriptor() {
            return RecordingChecks.descriptorFor("revoker", CheckKind.REQUEST);
        }

        @Override
        public List<AuditIssue> audit(HttpRequestResponse base, Http http) {
            OAuthHttp oauth = new OAuthHttp(http);
            try {
                for (int probe = 0; probe < PROBES; probe++) {
                    http.sendRequest(base.request());
                }
            } finally {
                oauth.forCleanup().postForm(REVOCATION, "token=issued", "application/json", Map.of());
            }
            return List.of();
        }
    }
}
