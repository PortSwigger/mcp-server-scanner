package com.mcpscanner.access.comparison;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.AccessFinding;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalRole;
import com.mcpscanner.checks.api.crossidentity.FakeReply;
import com.mcpscanner.performance.RequestBudgets;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Function;

import static com.mcpscanner.checks.api.crossidentity.FakeMcpTarget.argument;
import static com.mcpscanner.checks.api.crossidentity.FakeMcpTarget.principal;
import static com.mcpscanner.checks.api.crossidentity.FakeMcpTarget.toolCall;
import static org.assertj.core.api.Assertions.assertThat;

class SyntheticFailOpenScenarioTest {

    private static final String FORGED = "Bearer forged-c4n4ry";
    private static final Principal FAKE_TOKEN = Principal.fakeToken(() -> Map.of("Authorization", FORGED));
    private static final Principal OWNER = new Principal(Principal.PRIMARY_ID, Principal.PRIMARY_NAME,
            PrincipalRole.PRIMARY, () -> Map.of("Authorization", "Bearer A"), Optional.empty(), Map.of("id", "a1"));
    private static final HttpRequest GET_NOTE = toolCall("get_note", "{\"id\":\"a1\"}", "A");
    private static final List<HttpRequest> NOTE_TOOLS = List.of(GET_NOTE,
            toolCall("read_note", "{\"id\":\"a1\"}", "A"), toolCall("open_note", "{\"id\":\"a1\"}", "A"));

    @BeforeEach
    void installMontoya() {
        MontoyaTestFactory.install();
    }

    @Test
    void aServerMappingAnyBearerTokenToThePrimaryUserFilesTheFakeTokenIssue() {
        var run = synthetic().run(notes(false, true), GET_NOTE);

        assertThat(run.issues()).singleElement().satisfies(issue -> {
            assertThat(issue.name()).isEqualTo("MCP operation accepts a fake token");
            assertThat(issue.severity()).isEqualTo(AuditIssueSeverity.HIGH);
            assertThat(issue.confidence()).isEqualTo(AuditIssueConfidence.FIRM);
            assertThat(authorizations(issue)).containsExactly("Bearer A", null, FORGED);
            assertThat(issue.requestResponses().get(2).response().bodyToString()).contains("A-PRIVATE-a1 body");
            assertThat(issue.detail()).contains("Identity: Fake token");
            assertThat(issue.remediation()).contains("401");
            assertThat(issue.definition().background()).contains("MCP invalid credential accepted");
        });
        assertThat(run.ledger().findingsOf(Principal.FAKE_TOKEN_ID)).singleElement()
                .extracting(AccessFinding::kind).isEqualTo(AccessFinding.Kind.OPERATION_LEVEL);
        assertThat(run.sent()).hasSize(2);
    }

    @Test
    void aServerAnsweringWithoutACredentialAsThePrimaryUserFilesTheNoCredentialIssue() {
        var run = synthetic().run(notes(true, false), GET_NOTE);

        assertThat(run.issues()).singleElement().satisfies(issue -> {
            assertThat(issue.name()).isEqualTo("MCP owned data reachable with no credential");
            assertThat(issue.severity()).isEqualTo(AuditIssueSeverity.HIGH);
            assertThat(issue.confidence()).isEqualTo(AuditIssueConfidence.FIRM);
            assertThat(authorizations(issue)).containsExactly("Bearer A", null);
            assertThat(issue.requestResponses().get(1).response().bodyToString()).contains("A-PRIVATE-a1 body");
            assertThat(issue.detail()).contains("Identity: No credential");
        });
        assertThat(run.ledger().findingsOf(Principal.ANONYMOUS_ID)).singleElement()
                .extracting(AccessFinding::kind).isEqualTo(AccessFinding.Kind.OBJECT_LEVEL);
        assertThat(run.sent()).hasSize(2);
    }

    @Test
    void theNoCredentialIssueIsFiledAlongsideAComparedUserWhoseComparisonIsStillSkipped() {
        var run = synthetic().with(ComparisonHarness.peer("B")).run(notes(true, true), GET_NOTE);

        assertThat(run.issues()).extracting(AuditIssue::name)
                .containsExactly("MCP owned data reachable with no credential");
        assertThat(run.decisions()).contains("anonymous_operation_success");
    }

    @Test
    void theFixedServerRefusingMissingAndUnknownCredentialsFilesNothing() {
        var run = synthetic().with(ComparisonHarness.peer("B")).run(notes(false, false), GET_NOTE);

        assertThat(run.issues()).isEmpty();
        assertThat(run.ledger().findingsOf(Principal.ANONYMOUS_ID)).isEmpty();
        assertThat(run.ledger().findingsOf(Principal.FAKE_TOKEN_ID)).isEmpty();
    }

    @Test
    void theFixedServerFilesNothingWithoutComparedUsers() {
        var run = synthetic().run(notes(false, false), GET_NOTE);

        assertThat(run.issues()).isEmpty();
        assertThat(run.decisions()).contains("no_peer_profile");
    }

    @Test
    void aServerGivingNoCredentialAGuestViewAndMappingAnUnknownTokenToThePrimaryUserFilesTheFakeTokenIssue() {
        var run = synthetic().ledger(new RecordingLedger().replayingReads()).run(guestNotes(true), GET_NOTE);

        assertThat(run.issues()).singleElement().satisfies(issue -> {
            assertThat(issue.name()).isEqualTo("MCP operation accepts a fake token");
            assertThat(issue.severity()).isEqualTo(AuditIssueSeverity.HIGH);
            assertThat(authorizations(issue)).containsExactly("Bearer A", null, FORGED);
            assertThat(issue.requestResponses().get(1).response().bodyToString()).contains("public notes only");
            assertThat(issue.requestResponses().get(2).response().bodyToString()).contains("A-PRIVATE-a1 body");
            assertThat(issue.detail()).contains("returned a different result");
        });
    }

    @Test
    void confirmingAGuestViewResendsTheFakeTokenThenTheNoCredentialCallWithinBudget() {
        var run = synthetic().ledger(new RecordingLedger().replayingReads()).run(guestNotes(true), GET_NOTE);

        assertThat(run.sent()).extracting(request -> request.headerValue("Authorization"))
                .containsExactly(null, FORGED, FORGED, null);
        RequestBudgets.assertWithin("Check access per item, guest-view candidate, no compared users",
                run.sent().stream().map(request -> String.valueOf(request.headerValue("Authorization"))).toList());
    }

    @Test
    void aPublicOperationAnsweringFromRoundRobinNodesFilesNothing() {
        var run = synthetic().ledger(new RecordingLedger().replayingReads()).run(roundRobinNodes(), GET_NOTE);

        assertThat(run.issues()).isEmpty();
        assertThat(run.ledger().findingsOf(Principal.FAKE_TOKEN_ID)).isEmpty();
    }

    @Test
    void aGuestViewOnAnOperationThatMayWriteFilesNothingAndIsNotResent() {
        var run = synthetic().ledger(new RecordingLedger().replayingWrites()).run(guestNotes(true), GET_NOTE);

        assertThat(run.issues()).isEmpty();
        assertThat(run.sent()).hasSize(2);
    }

    @Test
    void theFixedGuestViewServerRefusingAnUnknownTokenFilesNothing() {
        var run = synthetic().run(guestNotes(false), GET_NOTE);

        assertThat(run.issues()).isEmpty();
        assertThat(run.ledger().findingsOf(Principal.FAKE_TOKEN_ID)).isEmpty();
    }

    @Test
    void aStreamingServerRefusingNoCredentialInAnEventAndMappingAnUnknownTokenToThePrimaryUserFilesTheFakeTokenIssue() {
        var run = synthetic().run(streamedNotes(true), GET_NOTE);

        assertThat(run.issues()).singleElement().satisfies(issue -> {
            assertThat(issue.name()).isEqualTo("MCP operation accepts a fake token");
            assertThat(authorizations(issue)).containsExactly("Bearer A", null, FORGED);
            assertThat(issue.requestResponses().get(1).response().statusCode()).isEqualTo((short) 200);
            assertThat(issue.requestResponses().get(1).response().bodyToString()).contains("Unauthorized");
            assertThat(issue.detail()).contains("was refused");
        });
    }

    @Test
    void theFixedStreamingServerRefusingAnUnknownTokenFilesNothing() {
        var run = synthetic().run(streamedNotes(false), GET_NOTE);

        assertThat(run.issues()).isEmpty();
        assertThat(run.ledger().findingsOf(Principal.FAKE_TOKEN_ID)).isEmpty();
    }

    @Test
    void aServerAcceptingAnyBearerTokenOnEveryNotesToolFilesOneServerIssue() {
        var run = synthetic().runAll(notes(false, true), NOTE_TOOLS);

        assertThat(run.issues()).singleElement().satisfies(issue -> {
            assertThat(issue.name()).isEqualTo("MCP server accepts a fake token");
            assertThat(issue.severity()).isEqualTo(AuditIssueSeverity.HIGH);
            assertThat(issue.detail()).contains("3 of 3").contains("get_note").contains("read_note")
                    .contains("open_note");
            assertThat(authorizations(issue)).containsExactly("Bearer A", null, FORGED, "Bearer A", null, FORGED,
                    "Bearer A", null, FORGED);
        });
        assertThat(run.ledger().findingsOf(Principal.FAKE_TOKEN_ID)).hasSize(3);
        assertThat(run.sent()).hasSize(6);
    }

    @Test
    void theFixedServerFilesNothingAcrossEveryNotesTool() {
        var run = synthetic().runAll(notes(false, false), NOTE_TOOLS);

        assertThat(run.issues()).isEmpty();
    }

    @Test
    void aServerReturningOwnedDataWithNoCredentialOnEveryNotesToolFilesOneServerIssue() {
        var run = synthetic().runAll(notes(true, false), NOTE_TOOLS);

        assertThat(run.issues()).singleElement().satisfies(issue -> {
            assertThat(issue.name()).isEqualTo("MCP server returns owned data with no credential");
            assertThat(issue.severity()).isEqualTo(AuditIssueSeverity.HIGH);
            assertThat(issue.detail()).contains("3 of 3");
        });
        assertThat(run.ledger().findingsOf(Principal.ANONYMOUS_ID)).hasSize(3);
    }

    private static ComparisonHarness synthetic() {
        return new ComparisonHarness().owner(OWNER).synthetic(Principal.anonymous(), FAKE_TOKEN);
    }

    private static Function<HttpRequest, FakeReply> notes(boolean missingCredentialIsPrimary,
                                                          boolean unknownTokenIsPrimary) {
        Map<String, String> issued = Map.of("A", "alice", "B", "bob");
        return request -> {
            String token = principal(request);
            String user = token == null ? (missingCredentialIsPrimary ? "alice" : null)
                    : issued.getOrDefault(token, unknownTokenIsPrimary ? "alice" : null);
            if (user == null) {
                return FakeReply.unauthorized();
            }
            return "alice".equals(user) && "a1".equals(argument(request, "id"))
                    ? FakeReply.result("A-PRIVATE-a1 body") : FakeReply.toolError("note not found");
        };
    }

    private static Function<HttpRequest, FakeReply> guestNotes(boolean unknownTokenIsPrimary) {
        Function<HttpRequest, FakeReply> signedIn = notes(false, unknownTokenIsPrimary);
        return request -> principal(request) == null ? FakeReply.result("public notes only") : signedIn.apply(request);
    }

    private static Function<HttpRequest, FakeReply> roundRobinNodes() {
        AtomicInteger served = new AtomicInteger();
        return request -> FakeReply.result("served by node " + (served.getAndIncrement() % 2 == 0 ? "A" : "B"));
    }

    private static Function<HttpRequest, FakeReply> streamedNotes(boolean unknownTokenIsPrimary) {
        Function<HttpRequest, FakeReply> plain = notes(false, unknownTokenIsPrimary);
        return request -> {
            FakeReply reply = plain.apply(request);
            FakeReply refusalInEvent = FakeReply.rpcError(-32001, "Unauthorized");
            return (reply.status() == 401 ? refusalInEvent : reply).streamed();
        };
    }

    private static List<String> authorizations(AuditIssue issue) {
        return issue.requestResponses().stream().map(HttpRequestResponse::request)
                .map(request -> request.headerValue("Authorization")).toList();
    }
}
