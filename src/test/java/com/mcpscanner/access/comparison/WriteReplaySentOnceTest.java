package com.mcpscanner.access.comparison;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalRole;
import com.mcpscanner.checks.api.crossidentity.FakeMcpTarget;
import com.mcpscanner.checks.api.crossidentity.FakeServers;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import com.mcpscanner.checks.api.crossidentity.FakeReply;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

import static com.mcpscanner.checks.api.crossidentity.FakeMcpTarget.toolCall;
import static org.assertj.core.api.Assertions.assertThat;

class WriteReplaySentOnceTest {

    private static final HttpRequest UPDATE_NOTE = toolCall("get_note", "{\"id\":\"a1\",\"format\":\"md\"}", "A");
    private static final HttpRequest ADMIN_REPORT = toolCall("admin_report", "{}", "A")
            .withAddedHeader("MCP-Protocol-Version", "2025-11-25");

    @BeforeEach
    void installMontoya() {
        MontoyaTestFactory.install();
    }

    @Test
    void aPeerGettingTheOwnersResultFromAWriteToolIsNotProbedWithRepeatsOrInventedValues() {
        var run = owning(Map.of("id", "a1")).ledger(new RecordingLedger().replayingWrites())
                .run(FakeServers.objectStore(true), UPDATE_NOTE);

        assertEachToolCallSentOnce(UPDATE_NOTE, run.sent());
        assertThat(run.sent()).allSatisfy(request -> assertThat(FakeMcpTarget.argument(request, "id")).isEqualTo("a1"));
        assertThat(run.decisions()).contains("probes:write_not_resent");
    }

    @Test
    void aWriteToolTheExpectationForbidsIsNotRetriedAtOlderProtocolVersions() {
        var run = new ComparisonHarness().with(lower("C"))
                .ledger(new RecordingLedger().expecting(AccessExpectation.NOT_LOWER).replayingWrites())
                .run(FakeServers.versionDependentScope(false), ADMIN_REPORT);

        assertEachToolCallSentOnce(ADMIN_REPORT, run.sent());
    }

    @Test
    void aRefusedWriteIsNotRetriedAtOlderProtocolVersions() {
        var run = new ComparisonHarness().with(ComparisonHarness.peer("B"))
                .ledger(new RecordingLedger().replayingWrites())
                .run(FakeServers.versionDependentScope(false), ADMIN_REPORT);

        assertEachToolCallSentOnce(ADMIN_REPORT, run.sent());
    }

    @Test
    void aPeerOwningObjectsTriggersNoForeignReferenceWritesAsTheOwner() {
        Principal peerOwningB1 = ComparisonHarness.identity("B", PrincipalRole.PEER,
                Map.of("Authorization", "Bearer B"), Optional.empty(), Map.of("id", "b1"));
        var run = ownerOf(Map.of("id", "a1")).with(peerOwningB1).ledger(new RecordingLedger().replayingWrites())
                .run(FakeServers.objectStore(true), UPDATE_NOTE);

        assertEachToolCallSentOnce(UPDATE_NOTE, run.sent());
        assertThat(run.sent()).noneSatisfy(request -> assertThat(FakeMcpTarget.argument(request, "id")).isEqualTo("b1"));
    }

    @ParameterizedTest(name = "refused at the current version with {0}")
    @MethodSource("refusalsThatProveTheToolDidNotRun")
    void aWriteRefusedBeforeItRanIsRetriedOnceAtAnOlderVersionAndRunsOnce(String label, FakeReply refusal) {
        AdminWrite server = new AdminWrite(refusal);
        var run = new ComparisonHarness().with(lower("C"))
                .ledger(new RecordingLedger().expecting(AccessExpectation.NOT_LOWER).replayingWrites())
                .run(server, ADMIN_REPORT);

        assertEachToolCallSentOncePerVersion(run.sent());
        assertThat(server.ranAs("C")).as("times C's write ran").isEqualTo(1);
        assertThat(run.decisions()).contains("peer_replay:accepted_at_protocol_2024-11-05");
        assertThat(run.issues()).hasSize(1);
    }

    @ParameterizedTest(name = "refused at the current version with {0}")
    @MethodSource("repliesThatDoNotProveTheToolDidNotRun")
    void aWriteWhoseRefusalDoesNotProveItDidNotRunIsNeverRetried(String label, FakeReply reply) {
        AdminWrite server = new AdminWrite(reply);
        var run = new ComparisonHarness().with(lower("C"))
                .ledger(new RecordingLedger().expecting(AccessExpectation.NOT_LOWER).replayingWrites())
                .run(server, ADMIN_REPORT);

        assertEachToolCallSentOnce(ADMIN_REPORT, run.sent());
        assertThat(server.ranAs("C")).isZero();
        assertThat(run.issues()).isEmpty();
    }

    static Stream<Arguments> refusalsThatProveTheToolDidNotRun() {
        return Stream.of(
                Arguments.of("HTTP 403", FakeReply.status(403, "{\"error\":\"forbidden\"}")),
                Arguments.of("HTTP 401", FakeReply.status(401, "{\"error\":\"unauthorized\"}")),
                Arguments.of("an authorization JSON-RPC error",
                        FakeReply.rpcError(-32001, "Forbidden: insufficient scope")));
    }

    static Stream<Arguments> repliesThatDoNotProveTheToolDidNotRun() {
        return Stream.of(
                Arguments.of("HTTP 500", FakeReply.status(500, "{\"error\":\"internal\"}")),
                Arguments.of("HTTP 429", FakeReply.status(429, "{\"error\":\"slow down\"}")),
                Arguments.of("HTTP 502 empty", FakeReply.status(502, "")),
                Arguments.of("a tool-level error", FakeReply.toolError("insufficient scopes for this tool")),
                Arguments.of("a non-authorization JSON-RPC error", FakeReply.rpcError(-32603, "Internal error")));
    }

    private static void assertEachToolCallSentOncePerVersion(List<HttpRequest> sent) {
        List<String> calls = sent.stream().filter(request -> "tools/call".equals(FakeMcpTarget.method(request)))
                .map(request -> FakeMcpTarget.principal(request) + " " + request.headerValue("MCP-Protocol-Version"))
                .toList();
        assertThat(calls).doesNotHaveDuplicates();
    }

    private static final class AdminWrite implements java.util.function.Function<HttpRequest, FakeReply> {
        private final FakeReply refusal;
        private final java.util.Map<String, Integer> ran = new java.util.concurrent.ConcurrentHashMap<>();

        AdminWrite(FakeReply refusal) {
            this.refusal = refusal;
        }

        @Override
        public FakeReply apply(HttpRequest request) {
            return FakeServers.authenticated(this::handle).apply(request);
        }

        private FakeReply handle(HttpRequest request) {
            String caller = FakeMcpTarget.principal(request);
            String version = request.headerValue("MCP-Protocol-Version");
            boolean legacy = version == null || version.equals("2024-11-05");
            if (!"A".equals(caller) && !legacy) {
                return refusal;
            }
            ran.merge(caller, 1, Integer::sum);
            return FakeReply.result("ADMIN-EFFECT report");
        }

        int ranAs(String caller) {
            return ran.getOrDefault(caller, 0);
        }
    }

    @Test
    void readToolsAreStillConfirmedByRepeatedSamples() {
        var run = owning(Map.of("id", "a1")).ledger(new RecordingLedger().replayingReads())
                .run(FakeServers.objectStore(true), UPDATE_NOTE);

        List<String> calls = toolCalls(run.sent());
        assertThat(calls).hasSizeGreaterThan(Set.copyOf(calls).size());
    }

    private static Principal lower(String token) {
        return ComparisonHarness.identity(token, PrincipalRole.LOWER, Map.of("Authorization", "Bearer " + token),
                Optional.empty(), Map.of());
    }

    private static ComparisonHarness owning(Map<String, String> owned) {
        return ownerOf(owned).with(ComparisonHarness.peer("B"));
    }

    private static ComparisonHarness ownerOf(Map<String, String> owned) {
        return new ComparisonHarness().owner(new Principal(Principal.PRIMARY_ID, Principal.PRIMARY_NAME,
                PrincipalRole.PRIMARY, () -> Map.of("Authorization", "Bearer A"), Optional.empty(), owned));
    }

    private static void assertEachToolCallSentOnce(HttpRequest ownersCall, List<HttpRequest> sent) {
        assertThat(toolCalls(Stream.concat(Stream.of(ownersCall), sent.stream()).toList())).hasSizeGreaterThan(1)
                .doesNotHaveDuplicates();
    }

    private static List<String> toolCalls(List<HttpRequest> sent) {
        return sent.stream().filter(request -> "tools/call".equals(FakeMcpTarget.method(request)))
                .map(request -> FakeMcpTarget.principal(request) + " " + FakeMcpTarget.tool(request) + " "
                        + FakeMcpTarget.arguments(request))
                .toList();
    }
}
