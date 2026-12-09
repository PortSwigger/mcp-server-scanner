package com.mcpscanner.access.comparison;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.crossidentity.FakeMcpTarget;
import com.mcpscanner.checks.api.crossidentity.FakeReply;
import com.mcpscanner.checks.api.crossidentity.IdentityIssue;
import com.mcpscanner.checks.api.crossidentity.OperationSeed;
import com.mcpscanner.testutil.ImmutableHttpRequest;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.tuple;

class FailOpenRollupTest {

    private static final String SERVER_FAKE_TOKEN = "MCP server accepts a fake token";
    private static final String SERVER_NO_CREDENTIAL = "MCP server returns owned data with no credential";
    private static final String ITEM_FAKE_TOKEN = "MCP operation accepts a fake token";
    private static final String ITEM_NO_CREDENTIAL = "MCP owned data reachable with no credential";
    private static final String ENDPOINT = "https://mcp.test/mcp";
    private static final String OTHER_ENDPOINT = "https://other.test/mcp";

    private final FailOpenRollup rollup = new FailOpenRollup(new AccessIssues(item -> true));

    @BeforeEach
    void installMontoya() {
        MontoyaTestFactory.install();
    }

    @ParameterizedTest(name = "{0} of {1} failed open rolls up: {2}")
    @CsvSource({"3, 3, true", "4, 5, true", "3, 4, false", "1, 1, false", "2, 2, true", "2, 3, false"})
    void aCallerFailingOpenOnEnoughComparedItemsRollsUpIntoOneServerIssue(int failed, int compared,
                                                                          boolean rollsUp) {
        IntStream.range(0, compared).forEach(index -> record(ENDPOINT, "tool_" + index, FailOpenCaller.FAKE_TOKEN,
                index < failed ? Optional.of(FindingKind.FAKE_TOKEN_ACCEPTED) : Optional.empty()));

        List<AuditIssue> issues = rollup.issues();

        if (rollsUp) {
            assertThat(issues).extracting(AuditIssue::name).containsExactly(SERVER_FAKE_TOKEN);
        } else {
            assertThat(issues).hasSize(failed).extracting(AuditIssue::name).containsOnly(ITEM_FAKE_TOKEN);
        }
    }

    @Test
    void aRolledUpCallerFilesNoPerItemIssueWhileTheOtherCallerOnTheSameServerStaysPerItem() {
        failOpen(ENDPOINT, FailOpenCaller.FAKE_TOKEN, FindingKind.FAKE_TOKEN_ACCEPTED, "a", "b", "c");
        failOpen(ENDPOINT, FailOpenCaller.NO_CREDENTIAL, FindingKind.NO_CREDENTIAL_REACHES_OWNED_DATA, "a");
        record(ENDPOINT, "b", FailOpenCaller.NO_CREDENTIAL, Optional.empty());
        record(ENDPOINT, "c", FailOpenCaller.NO_CREDENTIAL, Optional.empty());

        assertThat(rollup.issues()).extracting(AuditIssue::name)
                .containsExactlyInAnyOrder(SERVER_FAKE_TOKEN, ITEM_NO_CREDENTIAL);
    }

    @Test
    void theServerIssueTakesTheHighestSeverityOfItsItems() {
        failOpen(ENDPOINT, FailOpenCaller.FAKE_TOKEN, FindingKind.FAKE_TOKEN_ACCEPTED, "a", "b");
        failOpen(ENDPOINT, FailOpenCaller.FAKE_TOKEN, FindingKind.FAKE_TOKEN_REACHES_OWNED_DATA, "c");

        assertThat(rollup.issues()).singleElement().satisfies(issue -> {
            assertThat(issue.severity()).isEqualTo(AuditIssueSeverity.HIGH);
            assertThat(issue.confidence()).isEqualTo(AuditIssueConfidence.FIRM);
        });
    }

    @Test
    void aServerIssueOfMediumItemsIsMedium() {
        failOpen(ENDPOINT, FailOpenCaller.FAKE_TOKEN, FindingKind.FAKE_TOKEN_ACCEPTED, "a", "b");

        assertThat(rollup.issues()).singleElement().extracting(AuditIssue::severity)
                .isEqualTo(AuditIssueSeverity.MEDIUM);
    }

    @Test
    void theServerIssueCitesTheEvidenceOfAtMostThreeItemsHighSeverityFirst() {
        failOpen(ENDPOINT, FailOpenCaller.FAKE_TOKEN, FindingKind.FAKE_TOKEN_ACCEPTED, "m1", "m2", "m3");
        failOpen(ENDPOINT, FailOpenCaller.FAKE_TOKEN, FindingKind.FAKE_TOKEN_REACHES_OWNED_DATA, "h1", "h2");

        assertThat(rollup.issues()).singleElement().satisfies(issue -> assertThat(issue.requestResponses())
                .extracting(exchange -> FakeMcpTarget.tool(exchange.request()))
                .containsExactly("h1", "h2", "m1"));
    }

    @Test
    void theServerIssueDetailCountsTheComparedItemsAndListsEveryAffectedOperation() {
        failOpen(ENDPOINT, FailOpenCaller.FAKE_TOKEN, FindingKind.FAKE_TOKEN_ACCEPTED, "a", "b", "c", "d");
        record(ENDPOINT, "e", FailOpenCaller.FAKE_TOKEN, Optional.empty());

        assertThat(rollup.issues()).singleElement().satisfies(issue -> {
            assertThat(issue.detail()).contains(Principal.FAKE_TOKEN_NAME + " got the owner")
                    .contains("exact result on MCP operations on this server.")
                    .contains("4 of 5 MCP operations where its reply could be judged.");
            List.of("a", "b", "c", "d").forEach(tool -> assertThat(issue.detail()).contains(seed(ENDPOINT, tool).label()));
            assertThat(issue.detail()).doesNotContain(seed(ENDPOINT, "e").label());
            assertThat(issue.baseUrl()).isEqualTo(url(ENDPOINT));
        });
    }

    @Test
    void theNoCredentialServerIssueSharesTheFailOpenRemediationAndDescribesTheServer() {
        failOpen(ENDPOINT, FailOpenCaller.NO_CREDENTIAL, FindingKind.NO_CREDENTIAL_REACHES_OWNED_DATA, "a", "b");

        assertThat(rollup.issues()).singleElement().satisfies(issue -> {
            assertThat(issue.name()).isEqualTo(SERVER_NO_CREDENTIAL);
            assertThat(issue.severity()).isEqualTo(AuditIssueSeverity.HIGH);
            assertThat(issue.detail()).contains("2 of 2").contains(Principal.ANONYMOUS_NAME);
            assertThat(issue.remediation()).isEqualTo(FindingKind.NO_CREDENTIAL_REACHES_OWNED_DATA.remediation());
            assertThat(issue.definition().background()).contains("CWE-306");
        });
    }

    @Test
    void eachServerRollsUpSeparately() {
        failOpen(ENDPOINT, FailOpenCaller.FAKE_TOKEN, FindingKind.FAKE_TOKEN_ACCEPTED, "a", "b");
        failOpen(OTHER_ENDPOINT, FailOpenCaller.FAKE_TOKEN, FindingKind.FAKE_TOKEN_ACCEPTED, "a", "b");
        record(OTHER_ENDPOINT, "c", FailOpenCaller.FAKE_TOKEN, Optional.empty());

        assertThat(rollup.issues()).extracting(AuditIssue::name, AuditIssue::baseUrl).containsExactlyInAnyOrder(
                tuple(SERVER_FAKE_TOKEN, url(ENDPOINT)),
                tuple(ITEM_FAKE_TOKEN, url(OTHER_ENDPOINT)),
                tuple(ITEM_FAKE_TOKEN, url(OTHER_ENDPOINT)));
    }

    @Test
    void aLaterRunWithDifferentCountsOnTheSameServerConsolidatesIntoTheEarlierServerIssue() {
        AuditIssue earlier = fakeTokenServerIssue(ENDPOINT, 4, 5);
        AuditIssue later = fakeTokenServerIssue(ENDPOINT, 3, 3);

        assertThat(IdentityIssue.consolidate(earlier, later)).isEqualTo(ConsolidationAction.KEEP_EXISTING);
    }

    @Test
    void theFakeTokenAndNoCredentialServerIssuesStaySeparate() {
        failOpen(ENDPOINT, FailOpenCaller.NO_CREDENTIAL, FindingKind.NO_CREDENTIAL_REACHES_OWNED_DATA, "a", "b");
        AuditIssue noCredential = rollup.issues().get(0);

        assertThat(IdentityIssue.consolidate(noCredential, fakeTokenServerIssue(ENDPOINT, 2, 2)))
                .isEqualTo(ConsolidationAction.KEEP_BOTH);
    }

    @Test
    void nothingRecordedFilesNothing() {
        assertThat(rollup.issues()).isEmpty();
    }

    private static AuditIssue fakeTokenServerIssue(String endpoint, int failed, int compared) {
        FailOpenRollup run = new FailOpenRollup(new AccessIssues(item -> true));
        IntStream.range(0, compared).forEach(index -> {
            OperationSeed seed = seed(endpoint, "run" + compared + "_tool_" + index);
            Optional<Finding> finding = index < failed
                    ? Optional.of(finding(FindingKind.FAKE_TOKEN_ACCEPTED, FailOpenCaller.FAKE_TOKEN, seed.request()))
                    : Optional.empty();
            run.record(seed, List.of(new FailOpenTrial(FailOpenCaller.FAKE_TOKEN, finding)));
        });
        return run.issues().stream().filter(issue -> issue.name().equals(SERVER_FAKE_TOKEN)).findFirst()
                .orElseThrow();
    }

    private void failOpen(String endpoint, FailOpenCaller caller, FindingKind kind, String... tools) {
        List.of(tools).forEach(tool -> record(endpoint, tool, caller, Optional.of(kind)));
    }

    private void record(String endpoint, String tool, FailOpenCaller caller, Optional<FindingKind> failed) {
        OperationSeed seed = seed(endpoint, tool);
        rollup.record(seed, List.of(new FailOpenTrial(caller,
                failed.map(kind -> finding(kind, caller, seed.request())))));
    }

    private static Finding finding(FindingKind kind, FailOpenCaller caller, HttpRequest request) {
        Principal principal = caller == FailOpenCaller.FAKE_TOKEN
                ? Principal.fakeToken(() -> Map.of("Authorization", "Bearer forged")) : Principal.anonymous();
        HttpRequestResponse exchange = new FakeMcpTarget(ignored -> FakeReply.result("owner")).exchange(request);
        return new Finding(kind, "family", AuditIssueConfidence.FIRM, "observed", principal, List.of(exchange));
    }

    private static String url(String endpoint) {
        return seed(endpoint, "any").request().url();
    }

    private static OperationSeed seed(String endpoint, String tool) {
        return OperationSeed.of(ImmutableHttpRequest.post(endpoint, Map.of("Content-Type", "application/json"),
                "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"tools/call\",\"params\":{\"name\":\"" + tool
                        + "\",\"arguments\":{}}}")).orElseThrow();
    }
}
