package com.mcpscanner.performance;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.auth.BearerTokenAuthStrategy;
import com.mcpscanner.checks.api.AccessLedger;
import com.mcpscanner.checks.api.CheckCatalog;
import com.mcpscanner.checks.api.CheckRunner;
import com.mcpscanner.checks.api.CheckServices;
import com.mcpscanner.checks.api.PrincipalListings;
import com.mcpscanner.checks.api.PrincipalRoster;
import com.mcpscanner.checks.shared.collaborator.FakeCollaborator;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.scan.McpInsertionPointProvider;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class ReplyAnalysisGrowthTest {

    private static final String SMALL_REPLY = AdversarialReplyText.ofLength(1_000_000);
    private static final String LARGE_REPLY = AdversarialReplyText.ofLength(4_000_000);
    private static final int LARGE_REPLIES_PER_RUN = 4;
    private static final long ALLOWED_GROWTH = 10;
    private static final long NEGLIGIBLE_MILLIS = 3_000;
    private static final Duration LARGE_RUN_LIMIT = Duration.ofSeconds(60);
    private static final String TOOL_CALL = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\","
            + "\"params\":{\"name\":\"read_file\",\"arguments\":{\"path\":\"notes.txt\","
            + "\"url\":\"https://docs.example.test/a\",\"query\":\"hello\"}}}";

    @BeforeEach
    void installMontoya() {
        MontoyaTestFactory.install();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("catalogCheckIds")
    void replyAnalysisGrowsNoFasterThanTheReply(String checkId) {
        long small = analysisMillis(checkId, SMALL_REPLY);
        long largeMillis = assertTimeoutPreemptively(LARGE_RUN_LIMIT, () -> analysisMillis(checkId, LARGE_REPLY));

        System.out.printf("%s analysed %d large replies: 1 MB %d ms, 4 MB %d ms%n",
                checkId, LARGE_REPLIES_PER_RUN, small, largeMillis);
        assertThat(largeMillis)
                .as("%s: analysis of 4 MB replies took %d ms against %d ms for 1 MB", checkId, largeMillis, small)
                .isLessThanOrEqualTo(Math.max(NEGLIGIBLE_MILLIS, small * ALLOWED_GROWTH));
    }

    static Stream<String> catalogCheckIds() {
        return CheckCatalog.discover(CheckServices.standalone()).all().stream()
                .map(check -> check.descriptor().id())
                .filter(id -> !id.startsWith("fixture"));
    }

    private static long analysisMillis(String checkId, String filler) {
        LargeReplyHttp http = new LargeReplyHttp(filler, LARGE_REPLIES_PER_RUN);
        HttpRequestResponse base = http.sendRequest(toolCall());
        CheckServices services = services();
        long answeredBefore = http.answeringNanos();
        long start = System.nanoTime();
        try {
            new CheckRunner(http, new McpInsertionPointProvider()::provideInsertionPoints)
                    .run(CheckCatalog.discover(services).find(checkId).orElseThrow(), List.of(base));
            return (System.nanoTime() - start - (http.answeringNanos() - answeredBefore)) / 1_000_000;
        } finally {
            services.collaboratorWatch().shutdown();
        }
    }

    private static CheckServices services() {
        FakeCollaborator collaborator = new FakeCollaborator();
        return new CheckServices(McpEventLog.noop(), () -> new BearerTokenAuthStrategy("t"),
                () -> Optional.of(collaborator), Optional::empty, PrincipalRoster::empty, AccessLedger.noop(),
                PrincipalListings.unknown());
    }

    private static HttpRequest toolCall() {
        return HttpRequest.httpRequestFromUrl("http://mcp.example.test/mcp")
                .withMethod("POST")
                .withHeader("Content-Type", "application/json")
                .withHeader("Accept", "application/json, text/event-stream")
                .withHeader("Authorization", "Bearer t")
                .withHeader("Mcp-Session-Id", "session-1")
                .withBody(TOOL_CALL);
    }
}
