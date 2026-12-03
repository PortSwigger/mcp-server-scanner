package com.mcpscanner.access.comparison;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.access.SyntheticCall;
import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.checks.api.AccessOutcome;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.crossidentity.FakeMcpTarget;
import com.mcpscanner.checks.api.crossidentity.FakeReply;
import com.mcpscanner.checks.api.crossidentity.OperationReply;
import com.mcpscanner.checks.api.crossidentity.OperationSeed;
import com.mcpscanner.checks.api.crossidentity.TestPrincipals;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import static com.mcpscanner.checks.api.crossidentity.FakeMcpTarget.resourceRead;
import static com.mcpscanner.checks.api.crossidentity.FakeMcpTarget.toolCall;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

class FailOpenFindingsTest {

    private static final Principal OWNER = TestPrincipals.owner(Optional.empty());
    private static final Principal NO_CREDENTIAL = Principal.anonymous();
    private static final Principal FAKE_TOKEN = Principal.fakeToken(() -> Map.of("Authorization", "Bearer forged"));
    private static final HttpRequest GET_NOTE = toolCall("get_note", "{\"id\":\"a1\"}", "A");
    private static final OperationSeed SEED = OperationSeed.of(GET_NOTE).orElseThrow();
    private static final FakeReply PRIVATE_NOTE = FakeReply.result("A-PRIVATE-a1 body");
    private static final FakeReply GUEST_VIEW = FakeReply.result("public notes only");
    private static final String GUEST_BODY = GUEST_VIEW.body();

    private final Map<String, SyntheticCall> calls = new LinkedHashMap<>();
    private final Map<String, FakeReply> answers = new HashMap<>();
    private final Map<String, Deque<FakeReply>> resendAnswers = new HashMap<>();
    private final List<String> resent = new ArrayList<>();
    private boolean readOnlyItem = true;
    private OperationReply ownerReply;

    @BeforeEach
    void installMontoya() {
        MontoyaTestFactory.install();
        ownerReply = reply(PRIVATE_NOTE, GET_NOTE);
    }

    @Test
    void aFakeTokenGettingTheOwnersResultWhileNoCredentialIsRefusedIsAFirmMediumFindingWithoutOwnedValues() {
        answer(NO_CREDENTIAL, FakeReply.unauthorized());
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        List<Finding> findings = findings(Map.of(), AccessExpectation.ANY_SIGNED_IN);

        assertThat(findings).singleElement().satisfies(finding -> {
            assertThat(finding.kind()).isEqualTo(FindingKind.FAKE_TOKEN_ACCEPTED);
            assertThat(finding.principal()).isEqualTo(FAKE_TOKEN);
            assertThat(finding.confidence()).isEqualTo(AuditIssueConfidence.FIRM);
            assertThat(finding.evidence()).containsExactly(owner().exchange(),
                    calls.get(Principal.ANONYMOUS_ID).reply().exchange(),
                    calls.get(Principal.FAKE_TOKEN_ID).reply().exchange());
        });
    }

    @Test
    void aFakeTokenReachingACallThatNamesTheOwnersValueIsTheOwnedDataKind() {
        answer(NO_CREDENTIAL, FakeReply.unauthorized());
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of("id", "a1"), AccessExpectation.ANY_SIGNED_IN)).singleElement()
                .satisfies(finding -> {
                    assertThat(finding.kind()).isEqualTo(FindingKind.FAKE_TOKEN_REACHES_OWNED_DATA);
                    assertThat(finding.observation()).contains("a1");
                });
    }

    @Test
    void aFakeTokenWithADifferentResultFindsNothing() {
        answer(NO_CREDENTIAL, FakeReply.unauthorized());
        answer(FAKE_TOKEN, FakeReply.result("service account notes"));

        assertThat(findings(Map.of("id", "a1"), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
    }

    @Test
    void aRefusedFakeTokenFindsNothing() {
        answer(NO_CREDENTIAL, FakeReply.unauthorized());
        answer(FAKE_TOKEN, FakeReply.unauthorized());

        assertThat(findings(Map.of("id", "a1"), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
    }

    @Test
    void aFakeTokenFindingNeedsAnAnsweredNoCredentialRefusal() {
        calls.put(Principal.ANONYMOUS_ID, new SyntheticCall(SEED.item(), NO_CREDENTIAL, AccessOutcome.ERROR,
                OperationReply.none()));
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of("id", "a1"), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
    }

    @ParameterizedTest
    @MethodSource("noCredentialFailuresThatAreNotAuthenticationRefusals")
    void aFakeTokenFindingNeedsNoCredentialToBeRefusedForAuthentication(FakeReply noCredentialFailure) {
        answer(NO_CREDENTIAL, noCredentialFailure);
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
    }

    static Stream<FakeReply> noCredentialFailuresThatAreNotAuthenticationRefusals() {
        return Stream.of(new FakeReply(0, "", Map.of()), new FakeReply(429, "slow down", Map.of()),
                new FakeReply(503, "unavailable", Map.of()), new FakeReply(400, "bad request", Map.of()),
                FakeReply.rpcError(-32603, "internal error"));
    }

    @ParameterizedTest
    @ValueSource(ints = {401, 403})
    void aNoCredentialAuthenticationRefusalStatusLetsTheFakeTokenFindingFire(int status) {
        answer(NO_CREDENTIAL, new FakeReply(status, "", Map.of()));
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).singleElement()
                .extracting(Finding::kind).isEqualTo(FindingKind.FAKE_TOKEN_ACCEPTED);
    }

    @Test
    void theRefusedObservationSaysNoCredentialWasRefused() {
        answer(NO_CREDENTIAL, FakeReply.unauthorized());
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).singleElement()
                .extracting(Finding::observation).asString().contains("with no credential was refused");
    }

    @Test
    void aFakeTokenGettingTheOwnersResultWhileNoCredentialGetsAGuestViewIsAFirmMediumFinding() {
        answer(NO_CREDENTIAL, GUEST_VIEW);
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).singleElement().satisfies(finding -> {
            assertThat(finding.kind()).isEqualTo(FindingKind.FAKE_TOKEN_ACCEPTED);
            assertThat(finding.kind().severity(finding.confidence())).isEqualTo(AuditIssueSeverity.MEDIUM);
            assertThat(finding.principal()).isEqualTo(FAKE_TOKEN);
            assertThat(finding.confidence()).isEqualTo(AuditIssueConfidence.FIRM);
            assertThat(finding.observation()).contains("with no credential returned a different result");
            assertThat(finding.evidence()).containsExactly(owner().exchange(),
                    calls.get(Principal.ANONYMOUS_ID).reply().exchange(),
                    calls.get(Principal.FAKE_TOKEN_ID).reply().exchange());
        });
    }

    @Test
    void aGuestViewWithAFakeTokenReachingTheOwnersValueIsTheOwnedDataKind() {
        answer(NO_CREDENTIAL, GUEST_VIEW);
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of("id", "a1"), AccessExpectation.ANY_SIGNED_IN)).singleElement()
                .satisfies(finding -> {
                    assertThat(finding.kind()).isEqualTo(FindingKind.FAKE_TOKEN_REACHES_OWNED_DATA);
                    assertThat(finding.kind().severity(finding.confidence())).isEqualTo(AuditIssueSeverity.HIGH);
                    assertThat(finding.observation()).contains("a1");
                });
    }

    @Test
    void aGuestViewCandidateIsConfirmedByResendingTheFakeTokenThenTheNoCredentialCall() {
        answer(NO_CREDENTIAL, GUEST_VIEW);
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).hasSize(1);
        assertThat(resent).containsExactly(Principal.FAKE_TOKEN_ID, Principal.ANONYMOUS_ID);
    }

    @Test
    void aFakeTokenResendWithAnotherResultIsAVaryingPublicOperationAndFindsNothing() {
        answer(NO_CREDENTIAL, FakeReply.result("served by node B"));
        answer(FAKE_TOKEN, PRIVATE_NOTE);
        resendAnswer(FAKE_TOKEN, FakeReply.result("served by node B"));

        assertThat(trials(Map.of(), AccessExpectation.ANY_SIGNED_IN)).singleElement().satisfies(trial -> {
            assertThat(trial.caller()).isEqualTo(FailOpenCaller.FAKE_TOKEN);
            assertThat(trial.finding()).isEmpty();
        });
    }

    @Test
    void aNoCredentialResendWithAnotherGuestResultFindsNothing() {
        answer(NO_CREDENTIAL, FakeReply.result("tip of the day: B"));
        answer(FAKE_TOKEN, PRIVATE_NOTE);
        resendAnswer(NO_CREDENTIAL, FakeReply.result("tip of the day: C"));

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
        assertThat(resent).containsExactly(Principal.FAKE_TOKEN_ID, Principal.ANONYMOUS_ID);
    }

    @Test
    void aNoCredentialResendWithTheOwnersResultFindsNothing() {
        answer(NO_CREDENTIAL, GUEST_VIEW);
        answer(FAKE_TOKEN, PRIVATE_NOTE);
        resendAnswer(NO_CREDENTIAL, PRIVATE_NOTE);

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
    }

    @Test
    void aFailedNoCredentialResendFindsNothing() {
        answer(NO_CREDENTIAL, GUEST_VIEW);
        answer(FAKE_TOKEN, PRIVATE_NOTE);
        resendAnswer(NO_CREDENTIAL, new FakeReply(503, GUEST_BODY, Map.of()));

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
    }

    @Test
    void aGuestViewOnAnItemThatMayWriteFindsNothingAndResendsNothing() {
        readOnlyItem = false;
        answer(NO_CREDENTIAL, GUEST_VIEW);
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(trials(Map.of(), AccessExpectation.ANY_SIGNED_IN)).singleElement().satisfies(trial -> {
            assertThat(trial.caller()).isEqualTo(FailOpenCaller.FAKE_TOKEN);
            assertThat(trial.finding()).isEmpty();
        });
        assertThat(resent).isEmpty();
    }

    @Test
    void aRefusedNoCredentialFiresWithoutAnyResendEvenOnAnItemThatMayWrite() {
        readOnlyItem = false;
        answer(NO_CREDENTIAL, FakeReply.unauthorized());
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).hasSize(1);
        assertThat(resent).isEmpty();
    }

    @Test
    void aGuestViewWithADifferentFakeTokenResultResendsNothing() {
        answer(NO_CREDENTIAL, GUEST_VIEW);
        answer(FAKE_TOKEN, FakeReply.result("service account notes"));

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
        assertThat(resent).isEmpty();
    }

    @Test
    void aFakeTokenGettingTheGuestViewTooFindsNothing() {
        answer(NO_CREDENTIAL, GUEST_VIEW);
        answer(FAKE_TOKEN, GUEST_VIEW);

        assertThat(findings(Map.of("id", "a1"), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
    }

    @ParameterizedTest
    @MethodSource("noCredentialAnswersThatAreNeitherRefusalNorGuestView")
    void aGuestViewFindingNeedsNoCredentialToSucceed(FakeReply noCredentialAnswer) {
        answer(NO_CREDENTIAL, noCredentialAnswer);
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
    }

    static Stream<FakeReply> noCredentialAnswersThatAreNeitherRefusalNorGuestView() {
        return Stream.of(new FakeReply(0, GUEST_BODY, Map.of()), new FakeReply(429, GUEST_BODY, Map.of()),
                new FakeReply(503, GUEST_BODY, Map.of()), new FakeReply(400, GUEST_BODY, Map.of()),
                FakeReply.toolError("note not found"), FakeReply.rpcError(-32603, "internal error"));
    }

    @ParameterizedTest
    @MethodSource("streamedRefusals")
    void aStreamedNoCredentialRefusalLetsTheFakeTokenFindingFire(FakeReply streamedRefusal) {
        answer(NO_CREDENTIAL, streamedRefusal);
        answer(FAKE_TOKEN, PRIVATE_NOTE.streamed());

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).singleElement().satisfies(finding -> {
            assertThat(finding.kind()).isEqualTo(FindingKind.FAKE_TOKEN_ACCEPTED);
            assertThat(finding.observation()).contains("with no credential was refused");
        });
    }

    static Stream<FakeReply> streamedRefusals() {
        return Stream.of(FakeReply.rpcError(-32001, "Unauthorized").streamed(),
                FakeReply.toolError("Unauthorized: sign in first").streamed());
    }

    @ParameterizedTest
    @MethodSource("refusalsNotAnsweringTheCallsId")
    void aRefusalNotAnsweringTheCallsIdLetsTheFakeTokenFindingFire(FakeReply refusal) {
        answer(NO_CREDENTIAL, refusal);
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).singleElement().satisfies(finding -> {
            assertThat(finding.kind()).isEqualTo(FindingKind.FAKE_TOKEN_ACCEPTED);
            assertThat(finding.observation()).contains("with no credential was refused");
        });
    }

    static Stream<FakeReply> refusalsNotAnsweringTheCallsId() {
        String nullId = "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32001,\"message\":\"Unauthorized\"}}";
        String missingId = "{\"jsonrpc\":\"2.0\",\"error\":{\"code\":-32001,\"message\":\"Unauthorized\"}}";
        return Stream.of(FakeReply.json(nullId), new FakeReply(400, nullId, Map.of()), FakeReply.json(missingId),
                FakeReply.json("{\"error\":{\"message\":\"Unauthorized\"}}"), FakeReply.json(nullId).streamed());
    }

    @Test
    void aStreamedUnrelatedErrorIsNotARefusal() {
        answer(NO_CREDENTIAL, FakeReply.rpcError(-32603, "internal error").streamed());
        answer(FAKE_TOKEN, PRIVATE_NOTE.streamed());

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
    }

    @Test
    void aStreamedNoCredentialReplyWithTheOwnersResultIsTheOwnersResult() {
        answer(NO_CREDENTIAL, PRIVATE_NOTE.streamed());

        assertThat(findings(Map.of("id", "a1"), AccessExpectation.OWNER_ONLY)).singleElement()
                .extracting(Finding::kind).isEqualTo(FindingKind.NO_CREDENTIAL_REACHES_OWNED_DATA);
    }

    @Test
    void streamedGuestViewAndFakeTokenRepliesAreComparedAsPlainJson() {
        answer(NO_CREDENTIAL, GUEST_VIEW.streamed());
        answer(FAKE_TOKEN, PRIVATE_NOTE.streamed());

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).singleElement().satisfies(finding -> {
            assertThat(finding.kind()).isEqualTo(FindingKind.FAKE_TOKEN_ACCEPTED);
            assertThat(finding.observation()).contains("returned a different result");
        });
    }

    @Test
    void aStreamedFakeTokenReplyWithADifferentResultFindsNothing() {
        answer(NO_CREDENTIAL, GUEST_VIEW.streamed());
        answer(FAKE_TOKEN, FakeReply.result("service account notes").streamed());

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
    }

    @Test
    void aFakeTokenFindingNeedsANoCredentialCall() {
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of(), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
    }

    @Test
    void noCredentialGettingTheOwnersResultForTheOwnersValueIsAFirmFinding() {
        answer(NO_CREDENTIAL, PRIVATE_NOTE);
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        List<Finding> findings = findings(Map.of("id", "a1"), AccessExpectation.OWNER_ONLY);

        assertThat(findings).singleElement().satisfies(finding -> {
            assertThat(finding.kind()).isEqualTo(FindingKind.NO_CREDENTIAL_REACHES_OWNED_DATA);
            assertThat(finding.principal()).isEqualTo(NO_CREDENTIAL);
            assertThat(finding.confidence()).isEqualTo(AuditIssueConfidence.FIRM);
            assertThat(finding.observation()).contains("a1");
            assertThat(finding.evidence()).containsExactly(owner().exchange(),
                    calls.get(Principal.ANONYMOUS_ID).reply().exchange());
        });
    }

    @Test
    void noCredentialGettingTheOwnersResultWithoutOwnedValuesIsAPublicOperation() {
        answer(NO_CREDENTIAL, PRIVATE_NOTE);
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of("id", "b7"), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
    }

    @Test
    void anArgumentWhoseValueMatchesAnOwnedValueUnderAnotherNameIsNotOwnedData() {
        answer(NO_CREDENTIAL, PRIVATE_NOTE);

        assertThat(findingsFor(toolCall("search", "{\"limit\":3}", "A"), Map.of("project_id", "3"))).isEmpty();
    }

    @Test
    void anArgumentNamedLikeTheOwnedReferenceCarryingItsValueIsOwnedData() {
        answer(NO_CREDENTIAL, PRIVATE_NOTE);

        assertThat(findingsFor(toolCall("search", "{\"project_id\":3}", "A"), Map.of("project_id", "3")))
                .singleElement().extracting(Finding::kind).isEqualTo(FindingKind.NO_CREDENTIAL_REACHES_OWNED_DATA);
    }

    @Test
    void aResourceUriThatIsAnOwnedValueIsOwnedDataWhateverItsKey() {
        answer(NO_CREDENTIAL, PRIVATE_NOTE);

        assertThat(findingsFor(resourceRead("notes://a1", "A"), Map.of("note", "notes://a1")))
                .singleElement().extracting(Finding::kind).isEqualTo(FindingKind.NO_CREDENTIAL_REACHES_OWNED_DATA);
    }

    @Test
    void anItemSharedByDesignFindsNothing() {
        answer(NO_CREDENTIAL, PRIVATE_NOTE);
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of("id", "a1"), AccessExpectation.SHARED_BY_DESIGN)).isEmpty();
    }

    @ParameterizedTest
    @EnumSource(value = AccessExpectation.class, names = "SHARED_BY_DESIGN", mode = EnumSource.Mode.EXCLUDE)
    void everyOtherExpectationIsChecked(AccessExpectation expectation) {
        answer(NO_CREDENTIAL, FakeReply.unauthorized());
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(findings(Map.of(), expectation)).hasSize(1);
    }

    @Test
    void anUnusableOwnerReplyFindsNothing() {
        answer(NO_CREDENTIAL, FakeReply.unauthorized());
        answer(FAKE_TOKEN, FakeReply.toolError("note not found"));

        List<FailOpenTrial> trials = new FailOpenFindings(SEED, OWNER, Map.of("id", "a1"), confirmation(SEED))
                .trials(reply(FakeReply.toolError("note not found"), GET_NOTE), replies(), AccessExpectation.OWNER_ONLY);

        assertThat(trials).isEmpty();
    }

    @Test
    void noCredentialReturningTheOwnersResultForOwnedValuesIsAFailedNoCredentialTrial() {
        answer(NO_CREDENTIAL, PRIVATE_NOTE);
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(trials(Map.of("id", "a1"), AccessExpectation.OWNER_ONLY)).singleElement().satisfies(trial -> {
            assertThat(trial.caller()).isEqualTo(FailOpenCaller.NO_CREDENTIAL);
            assertThat(trial.finding()).isPresent();
            assertThat(trial.finding()).map(Finding::kind).contains(FindingKind.NO_CREDENTIAL_REACHES_OWNED_DATA);
        });
    }

    @Test
    void aRefusedNoCredentialAndARefusedFakeTokenOnOwnedValuesAreBothComparedWithoutFailingOpen() {
        answer(NO_CREDENTIAL, FakeReply.unauthorized());
        answer(FAKE_TOKEN, FakeReply.unauthorized());

        assertThat(trials(Map.of("id", "a1"), AccessExpectation.OWNER_ONLY))
                .extracting(FailOpenTrial::caller, trial -> trial.finding().isPresent())
                .containsExactly(tuple(FailOpenCaller.NO_CREDENTIAL, false),
                        tuple(FailOpenCaller.FAKE_TOKEN, false));
    }

    @Test
    void aGuestViewWithADifferentFakeTokenResultIsComparedWithoutFailingOpen() {
        answer(NO_CREDENTIAL, GUEST_VIEW);
        answer(FAKE_TOKEN, FakeReply.result("service account notes"));

        assertThat(trials(Map.of(), AccessExpectation.ANY_SIGNED_IN)).singleElement().satisfies(trial -> {
            assertThat(trial.caller()).isEqualTo(FailOpenCaller.FAKE_TOKEN);
            assertThat(trial.finding()).isEmpty();
        });
    }

    @Test
    void aFakeTokenAcceptedWhileNoCredentialIsRefusedIsAFailedFakeTokenTrial() {
        answer(NO_CREDENTIAL, FakeReply.unauthorized());
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(trials(Map.of(), AccessExpectation.ANY_SIGNED_IN)).singleElement().satisfies(trial -> {
            assertThat(trial.caller()).isEqualTo(FailOpenCaller.FAKE_TOKEN);
            assertThat(trial.finding()).isPresent();
            assertThat(trial.finding()).map(Finding::kind).contains(FindingKind.FAKE_TOKEN_ACCEPTED);
        });
    }

    @Test
    void noCredentialIsNotComparedOnACallWithoutOwnedValues() {
        answer(NO_CREDENTIAL, PRIVATE_NOTE);
        answer(FAKE_TOKEN, PRIVATE_NOTE);

        assertThat(trials(Map.of("id", "b7"), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
    }

    @ParameterizedTest
    @MethodSource("noCredentialFailuresThatAreNotAuthenticationRefusals")
    void anUnusableNoCredentialReplyComparesNeitherCaller(FakeReply noCredentialFailure) {
        answer(NO_CREDENTIAL, noCredentialFailure);
        answer(FAKE_TOKEN, FakeReply.unauthorized());

        assertThat(trials(Map.of("id", "a1"), AccessExpectation.OWNER_ONLY)).isEmpty();
    }

    @ParameterizedTest
    @MethodSource("noCredentialFailuresThatAreNotAuthenticationRefusals")
    void anUnusableFakeTokenReplyIsNotCompared(FakeReply fakeTokenFailure) {
        answer(NO_CREDENTIAL, FakeReply.unauthorized());
        answer(FAKE_TOKEN, fakeTokenFailure);

        assertThat(trials(Map.of(), AccessExpectation.ANY_SIGNED_IN)).isEmpty();
    }

    @Test
    void anItemSharedByDesignComparesNoCaller() {
        answer(NO_CREDENTIAL, FakeReply.unauthorized());
        answer(FAKE_TOKEN, FakeReply.unauthorized());

        assertThat(trials(Map.of("id", "a1"), AccessExpectation.SHARED_BY_DESIGN)).isEmpty();
    }

    private List<FailOpenTrial> trials(Map<String, String> ownerReferences, AccessExpectation expectation) {
        return new FailOpenFindings(SEED, OWNER, ownerReferences, confirmation(SEED))
                .trials(owner(), replies(), expectation);
    }

    private List<Finding> findings(Map<String, String> ownerReferences, AccessExpectation expectation) {
        return findingsOf(trials(ownerReferences, expectation));
    }

    private List<Finding> findingsFor(HttpRequest ownerRequest, Map<String, String> ownerReferences) {
        OperationSeed seed = OperationSeed.of(ownerRequest).orElseThrow();
        return findingsOf(new FailOpenFindings(seed, OWNER, ownerReferences, confirmation(seed))
                .trials(owner(), replies(), AccessExpectation.OWNER_ONLY));
    }

    private static List<Finding> findingsOf(List<FailOpenTrial> trials) {
        return trials.stream().flatMap(trial -> trial.finding().stream()).toList();
    }

    private OperationReply owner() {
        return ownerReply;
    }

    private SyntheticReplies replies() {
        return new SyntheticReplies(calls, null);
    }

    private void answer(Principal principal, FakeReply reply) {
        answers.put(principal.id(), reply);
        calls.put(principal.id(), new SyntheticCall(SEED.item(), principal, AccessOutcome.REFUSED,
                reply(reply, callerRequest(principal))));
    }

    private void resendAnswer(Principal principal, FakeReply reply) {
        resendAnswers.computeIfAbsent(principal.id(), id -> new ArrayDeque<>()).add(reply);
    }

    private GuestViewConfirmation confirmation(OperationSeed seed) {
        return new GuestViewConfirmation(seed, readOnlyItem, (principal, resentSeed) -> {
            resent.add(principal.id());
            FakeReply queued = resendAnswers.getOrDefault(principal.id(), new ArrayDeque<>()).poll();
            return reply(queued == null ? answers.get(principal.id()) : queued, callerRequest(principal));
        });
    }

    private static HttpRequest callerRequest(Principal principal) {
        return GET_NOTE.withRemovedHeader("Authorization").withAddedHeader("X-Caller", principal.id());
    }

    private static OperationReply reply(FakeReply reply, HttpRequest request) {
        return OperationReply.of(new FakeMcpTarget(ignored -> reply).exchange(request));
    }
}
