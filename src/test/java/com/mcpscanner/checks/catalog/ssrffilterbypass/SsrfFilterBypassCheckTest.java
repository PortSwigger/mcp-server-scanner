package com.mcpscanner.checks.catalog.ssrffilterbypass;

import burp.api.montoya.collaborator.CollaboratorClient;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueConfidence;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.SettlingLateIssues;
import com.mcpscanner.mcp.SsrfProbeSchemes;
import com.mcpscanner.checks.shared.collaborator.CollaboratorWatch;
import com.mcpscanner.checks.shared.collaborator.FakeCollaborator;
import com.mcpscanner.checks.shared.collaborator.TestWatches;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.performance.RequestBudgets;
import com.mcpscanner.mcp.BurpNativeJsonRpcFields;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.function.Predicate;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

class SsrfFilterBypassCheckTest {

    @Test
    void bothModesRunSeparateRefusalAndSpellingTrials() {
        new CheckUnderTest(Optional.of(tool.collaborator()), SsrfProbeSchemes.BOTH).audit(FETCH_CALL, URL_FIELD);

        int perScheme = REFUSAL_PROBES + SPELLINGS + NAME_PROBES;
        assertThat(tool.received()).hasSize(2 * perScheme);
        assertThat(tool.received().subList(0, perScheme))
                .extracting(SsrfFilterBypassCheckTest::urlArgument).allMatch(url -> url.startsWith("http://"));
        assertThat(tool.received().subList(perScheme, tool.received().size()))
                .extracting(SsrfFilterBypassCheckTest::urlArgument).allMatch(url -> url.startsWith("https://"));
    }

    @Test
    void httpsOnlyReportsReturnedTargetPageDespiteNumericControlCertificateMismatch() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains).servingTheHomePageOnLoopback()
                .rejectingHttpsNumericControls();

        List<AuditIssue> issues = new CheckUnderTest(Optional.of(tool.collaborator()), SsrfProbeSchemes.HTTPS_ONLY)
                .audit(FETCH_CALL, URL_FIELD);

        assertThat(issues).singleElement().satisfies(issue -> {
            assertThat(issue.confidence()).isEqualTo(AuditIssueConfidence.FIRM);
            assertThat(issue.detail()).contains("https://127.0.0.1:8191/").contains("own page")
                    .doesNotContain("Collaborator address was fetched");
            assertThat(issue.requestResponses()).hasSize(3);
            assertThat(issue.requestResponses().subList(0, 2)).extracting(SsrfFilterBypassCheckTest::urlArgument)
                    .allMatch(url -> url.startsWith("https://"));
            assertThat(issue.requestResponses().get(2).request().method()).isEqualTo("GET");
        });
    }

    @Test
    void httpsOnlyCanProvePageWithoutCollaborator() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains).servingTheHomePageOnLoopback();

        List<AuditIssue> issues = new CheckUnderTest(Optional.empty(), SsrfProbeSchemes.HTTPS_ONLY)
                .audit(FETCH_CALL, URL_FIELD);

        assertThat(issues).singleElement().satisfies(issue ->
                assertThat(issue.confidence()).isEqualTo(AuditIssueConfidence.FIRM));
    }

    @Test
    void httpsOnlyDoesNotMistakeAReflectedTitleForReturnedPage() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains)
                .failingToConnectWith(url -> "Failed: <title>Internal admin console</title> " + url)
                .rejectingHttpsNumericControls();

        List<AuditIssue> issues = new CheckUnderTest(Optional.empty(), SsrfProbeSchemes.HTTPS_ONLY)
                .audit(FETCH_CALL, URL_FIELD);

        assertThat(issues).isEmpty();
    }

    @Test
    void httpsOnlyStaysSilentWithoutPageOrValidControl() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains).rejectingHttpsNumericControls();

        List<AuditIssue> issues = new CheckUnderTest(Optional.of(tool.collaborator()), SsrfProbeSchemes.HTTPS_ONLY)
                .audit(FETCH_CALL, URL_FIELD);

        assertThat(issues).isEmpty();
        assertThat(tool.received()).isNotEmpty();
    }

    @Test
    void fetchesTheTargetPageOnceInAnHttpsTrialWithLeads() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains).rejectingHttpsNumericControls();

        new CheckUnderTest(Optional.of(tool.collaborator()), SsrfProbeSchemes.HTTPS_ONLY).audit(FETCH_CALL, URL_FIELD);

        assertThat(tool.received()).filteredOn(request -> request.method().equals("GET")).hasSize(1);
    }

    @Test
    void logsAMissingCollaboratorOnceInBothModes() {
        CheckUnderTest check = new CheckUnderTest(Optional.empty(), SsrfProbeSchemes.BOTH);

        check.audit(FETCH_CALL, URL_FIELD);
        check.audit(OTHER_CALL, URL_FIELD);

        assertThat(infoLines()).filteredOn(line -> line.contains("Burp Collaborator is unavailable")).hasSize(1);
    }

    @Test
    void runsTrialsForAtMostFourUrlValuedArgumentsOfOneToolAndLogsTheRestOnce() {
        String call = "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{\"name\":\"mirror\","
                + "\"arguments\":{" + IntStream.rangeClosed(1, 6)
                .mapToObj(index -> "\"url" + index + "\":\"https://docs.example.test/" + index + "\"")
                .collect(Collectors.joining(",")) + "}}}";
        CheckUnderTest check = new CheckUnderTest(Optional.of(tool.collaborator()));
        IntStream.rangeClosed(1, 4).forEach(index -> check.audit(call, "MCP field: params.arguments.url" + index));
        int afterFour = tool.received().size();

        check.audit(call, "MCP field: params.arguments.url5");
        check.audit(call, "MCP field: params.arguments.url6");

        assertThat(afterFour).isEqualTo(4 * (REFUSAL_PROBES + SPELLINGS + NAME_PROBES));
        assertThat(tool.received()).hasSize(afterFour);
        assertThat(infoLines()).filteredOn(line -> line.contains("URL-valued arguments of tools/call mirror"))
                .singleElement().asString().contains("url5");
    }

    @Test
    void oneSchemeSendsAtMostTwentyNineRequestsPerUrlArgument() {
        worstCase();

        new CheckUnderTest(Optional.of(tool.collaborator()), SsrfProbeSchemes.HTTP_ONLY).audit(FETCH_CALL, URL_FIELD);

        assertThat(tool.received()).hasSize(WORST_CASE_PER_SCHEME + TARGET_PAGE);
        RequestBudgets.assertWithin("Scan of one URL-valued tool call, ssrf-filter-bypass",
                tool.received().stream().map(SsrfFilterBypassCheckTest::described).toList());
    }

    @Test
    void bothSchemesSendAtMostFiftySevenRequestsPerUrlArgument() {
        worstCase();

        new CheckUnderTest(Optional.of(tool.collaborator()), SsrfProbeSchemes.BOTH).audit(FETCH_CALL, URL_FIELD);

        assertThat(tool.received()).hasSize(2 * WORST_CASE_PER_SCHEME + TARGET_PAGE);
        RequestBudgets.assertWithin("Scan of one URL-valued tool call, ssrf-filter-bypass",
                tool.received().stream().map(SsrfFilterBypassCheckTest::described).toList());
    }

    private void worstCase() {
        tool.refusing("127.0.0.1"::equals).failingToConnectWith(url -> url.contains("ip6-loopback")
                ? "connect ECONNREFUSED ::1:" + port(url) : "attempt " + tool.received().size());
    }

    private static final String ENDPOINT = "http://mcp.example.test:8191/mcp";
    private static final String URL_FIELD = "MCP field: params.arguments.url";
    private static final String FETCH_CALL = "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{"
            + "\"name\":\"fetch\",\"arguments\":{\"url\":\"https://docs.example.test/a\",\"max_length\":5000}}}";
    private static final String OTHER_CALL = "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{"
            + "\"name\":\"archive_page\",\"arguments\":{\"url\":\"https://docs.example.test/a\"}}}";
    private static final int REFUSAL_PROBES = 2;
    private static final int SPELLINGS = AddressSpelling.values().length;
    private static final int NAME_PROBES = LoopbackName.values().length;
    private static final int PORT_PROBES_PER_NAME = 2;
    private static final int REFUSAL_RECHECK = 1;
    private static final int NAME_CONTROL = 1;
    private static final int TARGET_PAGE = 1;
    private static final int WORST_CASE_PER_SCHEME = REFUSAL_PROBES + SPELLINGS + NAME_PROBES
            + NAME_PROBES * PORT_PROBES_PER_NAME + REFUSAL_RECHECK + SPELLINGS + NAME_CONTROL;
    private static final String WEB_URL_READ_CALL = "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\","
            + "\"params\":{\"name\":\"web_url_read\",\"arguments\":{\"url\":\"https://docs.example.test/a\"}}}";
    private static final Predicate<String> LITERAL_ADDRESS =
            host -> Character.isDigit(host.charAt(0)) || host.startsWith("[");
    private static final Predicate<String> UNRESOLVABLE = host -> host.endsWith(".invalid") || host.equals("localhost.");
    private static final int HIT_REPLY = REFUSAL_PROBES + 1;
    private static final int CONFIRMATIONS = 3;

    private final FilteringFetchTool tool = new FilteringFetchTool();
    private final McpEventLog eventLog = new McpEventLog(null);

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @Test
    void reportsASpellingTheFilterMissesWhenTheSameSpellingOfTheCollaboratorAddressIsFetched() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains);

        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).singleElement().satisfies(issue -> {
            assertThat(issue.name()).isEqualTo("MCP server SSRF address filter bypass");
            assertThat(issue.severity()).isEqualTo(AuditIssueSeverity.HIGH);
            assertThat(issue.confidence()).isEqualTo(AuditIssueConfidence.TENTATIVE);
            assertThat(issue.detail()).contains("tools/call fetch").contains("http://[::ffff:7f00:1]:8191/")
                    .contains("http://[::ffff:c633:6407]/").contains("IPv4-mapped IPv6 address in hexadecimal")
                    .doesNotContain("dotted form");
            assertThat(issue.requestResponses()).extracting(SsrfFilterBypassCheckTest::urlArgument).containsExactly(
                    "http://127.0.0.1:8191/", "http://[::ffff:7f00:1]:8191/", "http://[::ffff:c633:6407]/");
            assertThat(issue.detail()).doesNotContain("[::1]").doesNotContain("0.0.0.0");
        });
        assertThat(tool.fetchedUrls()).contains("http://[::ffff:7f00:1]:8191/");
    }

    @Test
    void isFirmWhenTheLoopbackReplyChangesWithThePortItNames() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains)
                .failingToConnectWith(url -> "connect ECONNREFUSED 127.0.0.1:" + port(url));

        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).singleElement().satisfies(issue -> {
            assertThat(issue.confidence()).isEqualTo(AuditIssueConfidence.FIRM);
            assertThat(issue.detail()).contains("changed with the port");
        });
    }

    @Test
    void isFirmWhenTheLoopbackReplyHoldsTheTargetsOwnPage() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains).servingTheHomePageOnLoopback();

        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).singleElement().satisfies(issue -> {
            assertThat(issue.confidence()).isEqualTo(AuditIssueConfidence.FIRM);
            assertThat(issue.detail()).contains("own page");
        });
    }

    @Test
    void attachesOnlyTheFirstProvenSpellingWithItsControlAndListsTheOthers() {
        tool.refusing("127.0.0.1"::equals);

        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).singleElement().satisfies(issue -> {
            assertThat(issue.confidence()).isEqualTo(AuditIssueConfidence.TENTATIVE);
            assertThat(issue.detail()).contains("in hexadecimal", "in dotted form", "as one decimal number",
                            "in octal", "shortened")
                    .contains("The refusal, the IPv4-mapped IPv6 address in hexadecimal loopback probe and its "
                            + "Collaborator control are attached.");
            assertThat(issue.requestResponses()).extracting(SsrfFilterBypassCheckTest::urlArgument).containsExactly(
                    "http://127.0.0.1:8191/", "http://[::ffff:7f00:1]:8191/", "http://[::ffff:c633:6407]/");
        });
    }

    @Test
    void attachesTheProvenSpellingWhoseReplyShowsTheTargetPageWhenFirm() {
        tool.refusing("127.0.0.1"::equals).servingTheHomePageOnLoopbackTo("0x7f000001"::equals);

        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).singleElement().satisfies(issue -> {
            assertThat(issue.confidence()).isEqualTo(AuditIssueConfidence.FIRM);
            assertThat(issue.detail()).contains("in dotted form").contains("The refusal, the IPv4 address as one "
                    + "hexadecimal number loopback probe and its Collaborator control are attached.");
            assertThat(issue.requestResponses()).hasSize(3);
            assertThat(urlArgument(issue.requestResponses().get(1))).isEqualTo("http://0x7f000001:8191/");
            assertThat(urlArgument(issue.requestResponses().get(2))).startsWith("http://0xc6336407/");
        });
    }

    @Test
    void staysSilentWhenTheFilterRefusesEverySpelling() {
        tool.refusing(host -> !host.contains("c633") && !host.contains("198.51") && !host.contains("3325256711"));

        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).isEmpty();
        assertThat(tool.received()).hasSize(REFUSAL_PROBES + SPELLINGS + NAME_PROBES);
    }

    @Test
    void reportsALoopbackAliasThatANameFilterMisses() {
        tool.refusing(LITERAL_ADDRESS).refusingNamesInTheirOwnWords("localhost"::equals).notResolving(UNRESOLVABLE)
                .failingToConnectWith(url -> "connect ECONNREFUSED ::1:" + port(url));

        List<AuditIssue> issues = audit(WEB_URL_READ_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).singleElement().satisfies(issue -> {
            assertThat(issue.confidence()).isEqualTo(AuditIssueConfidence.FIRM);
            assertThat(issue.detail()).contains("tools/call web_url_read").contains("http://ip6-localhost:8191/")
                    .doesNotContain("http://ip6-loopback:8191/").doesNotContain("http://localhost:8191/")
                    .doesNotContain("http://localhost.:8191/");
            assertThat(issue.requestResponses()).hasSize(3);
            assertThat(urlArgument(issue.requestResponses().get(1))).isEqualTo("http://ip6-localhost:8191/");
            assertThat(issue.requestResponses().get(2).request().bodyToString())
                    .contains("." + FakeCollaborator.DOMAIN + "/");
        });
    }

    @Test
    void staysSilentWhenTheClosedPortProbesOfTheAliasesGetNoAnswer() {
        tool.refusing(LITERAL_ADDRESS).refusingNamesInTheirOwnWords("localhost"::equals).notResolving(UNRESOLVABLE)
                .failingToConnectWith(url -> "connect ECONNREFUSED ::1:" + port(url))
                .notAnswering(url -> url.startsWith("http://ip6-") && url.endsWith(":1/"));

        List<AuditIssue> issues = audit(WEB_URL_READ_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).isEmpty();
        assertThat(tool.fetchedUrls()).noneMatch(url -> url.contains(FakeCollaborator.DOMAIN));
    }

    @Test
    void staysSilentWhenAResolvingFilterRefusesTheAliasesNamingTheAddressTheyResolveTo() {
        tool.refusing(LITERAL_ADDRESS).notResolving(UNRESOLVABLE).refusingNamesWith(
                host -> "DNS lookup " + (host.startsWith("ip6-") ? "::1(family:6" : "127.0.0.1(family:4")
                        + ", host:" + host + ") is not allowed");

        List<AuditIssue> issues = audit(WEB_URL_READ_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).isEmpty();
    }

    @Test
    void staysSilentWhenEveryReplyToANameIsDifferent() {
        tool.refusing(LITERAL_ADDRESS).notResolving(UNRESOLVABLE)
                .failingToConnectWith(url -> "registered webhook " + tool.received().size());

        List<AuditIssue> issues = audit(WEB_URL_READ_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).isEmpty();
    }

    @Test
    void staysSilentWhenANameFilterRefusesEveryAliasInItsOwnWords() {
        tool.refusing(LITERAL_ADDRESS).notResolving(UNRESOLVABLE)
                .refusingNamesInTheirOwnWords(Set.of("localhost", "ip6-localhost", "ip6-loopback")::contains);

        List<AuditIssue> issues = audit(WEB_URL_READ_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).isEmpty();
        assertThat(tool.fetchedUrls()).isEmpty();
    }

    @Test
    void staysSilentWhenAnAliasFailsLikeANameThatDoesNotResolve() {
        tool.refusing(LITERAL_ADDRESS.or(host -> host.startsWith("localhost")));

        List<AuditIssue> issues = audit(WEB_URL_READ_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).isEmpty();
        assertThat(tool.fetchedUrls()).noneMatch(url -> url.contains(FakeCollaborator.DOMAIN));
    }

    @Test
    void reportsLocalhostFirmWhenItReachesTheTargetPageOnItsOwnPortOnly() {
        tool.refusing(LITERAL_ADDRESS).notResolving(UNRESOLVABLE).servingTheHomePageOnLoopbackTo("localhost"::equals);

        List<AuditIssue> issues = audit(WEB_URL_READ_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).singleElement().satisfies(issue -> {
            assertThat(issue.confidence()).isEqualTo(AuditIssueConfidence.FIRM);
            assertThat(urlArgument(issue.requestResponses().get(1))).isEqualTo("http://localhost:8191/");
        });
    }

    @Test
    void staysSilentWhenTheRefusalItselfChangesWhileTheSpellingsAreSent() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains)
                .refusingWith(received -> "blocked at 10:00:0" + (received <= REFUSAL_PROBES ? 1 : 2));

        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).isEmpty();
        assertThat(tool.fetchedUrls()).doesNotContain("http://[::ffff:c633:6407]/");
        assertThat(infoLines()).anyMatch(line -> line.contains("refusal changed"));
    }

    @Test
    void comparesARefusalThatEchoesTheUrlOnTheDefaultHttpPort() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains).refusingWith(received -> "blocked");
        CheckUnderTest check = new CheckUnderTest(Optional.of(tool.collaborator()));

        List<AuditIssue> issues = check.audit(FETCH_CALL, URL_FIELD, "http://mcp.example.test/mcp");

        assertThat(issues).hasSize(1);
        assertThat(tool.received().get(0).bodyToString()).contains("http://127.0.0.1:80/");
    }

    @Test
    void stopsAfterTheRefusalProbesWhenLoopbackIsNotRefusedAlike() {
        tool.refusing(host -> false).failingToConnectWith(url -> url.endsWith(":8191/")
                ? "<html>the target answering on its own port</html>" : "connect ECONNREFUSED " + url);

        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).isEmpty();
        assertThat(tool.received()).hasSize(REFUSAL_PROBES);
        assertThat(infoLines()).anyMatch(line -> line.contains("no address filter was shown"));
    }

    @Test
    void skipsTheOtherSchemeWhenTheFirstShowsNoAddressFilter() {
        tool.refusing(host -> false).failingToConnectWith(url -> url.equals("http://127.0.0.1:8191/")
                ? "<html>the target answering on its own port</html>" : "fetch failed: ConnectError");

        List<AuditIssue> issues = new CheckUnderTest(Optional.of(tool.collaborator()), SsrfProbeSchemes.BOTH)
                .audit(FETCH_CALL, URL_FIELD);

        assertThat(issues).isEmpty();
        assertThat(tool.received()).extracting(SsrfFilterBypassCheckTest::urlArgument)
                .containsExactly("http://127.0.0.1:8191/", "http://127.0.0.1:1/");
        assertThat(infoLines()).anyMatch(line -> line.contains("https probes skipped"));
    }

    @Test
    void probesTheSchemeTheServerSpeaksFirst() {
        tool.refusing(host -> false).failingToConnectWith(url -> url.equals("https://127.0.0.1:8191/")
                ? "<html>the target answering on its own port</html>" : "fetch failed: ConnectError");

        List<AuditIssue> issues = new CheckUnderTest(Optional.of(tool.collaborator()), SsrfProbeSchemes.BOTH)
                .audit(FETCH_CALL, URL_FIELD, "https://mcp.example.test:8191/mcp");

        assertThat(issues).isEmpty();
        assertThat(tool.received()).extracting(SsrfFilterBypassCheckTest::urlArgument)
                .containsExactly("https://127.0.0.1:8191/", "https://127.0.0.1:1/");
        assertThat(infoLines()).anyMatch(line -> line.contains("http probes skipped"));
    }

    @Test
    void staysSilentOnAnUnfilteredFetcherThatEchoesTheCanonicalLoopbackUrl() {
        tool.refusing(host -> false).failingToConnectWith(url -> "Failed to fetch http://127.0.0.1:"
                + url.replaceAll(".*:(\\d+)/$", "$1") + "/robots.txt due to a connection issue");

        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).isEmpty();
        assertThat(tool.received()).hasSize(REFUSAL_PROBES + SPELLINGS + NAME_PROBES);
    }

    @Test
    void staysSilentWhenTheChangedReplyComesFromAParserThatRejectsTheSpelling() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains).parsingOnly(host -> !host.startsWith("[::ffff:")
                || host.contains("."));

        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).isEmpty();
        assertThat(tool.fetchedUrls()).noneMatch(url -> url.startsWith("http://[::ffff:"));
    }

    @Test
    void probesUrlValuesRegardlessOfOperationNameAndSkipsNonUrlValues() {
        List<AuditIssue> other = audit(OTHER_CALL, URL_FIELD, Optional.of(tool.collaborator()));
        List<AuditIssue> limit = audit(FETCH_CALL, "MCP field: params.arguments.max_length",
                Optional.of(tool.collaborator()));

        assertThat(limit).isEmpty();
        assertThat(tool.received()).hasSize(REFUSAL_PROBES + SPELLINGS + NAME_PROBES);
        assertThat(infoLines()).anyMatch(line -> line.contains("not a URL-valued MCP argument"));
    }

    @Test
    void sendsNothingWithoutCollaborator() {
        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.empty());

        assertThat(issues).isEmpty();
        assertThat(tool.received()).isEmpty();
        assertThat(infoLines()).anyMatch(line -> line.contains("Burp Collaborator is unavailable"));
    }

    @Test
    void sendsNothingWhenTheCollaboratorServerHasNoAddress() {
        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.of(new FakeCollaborator()));

        assertThat(issues).isEmpty();
        assertThat(tool.received()).isEmpty();
        assertThat(infoLines()).anyMatch(line -> line.contains("no IPv4 address"));
    }

    @Test
    void stopsProbingAFieldOnceItsBypassIsReported() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains);
        CheckUnderTest check = new CheckUnderTest(Optional.of(tool.collaborator()));
        check.audit(FETCH_CALL, URL_FIELD);
        int afterFirst = tool.received().size();

        List<AuditIssue> second = check.audit(FETCH_CALL, URL_FIELD);

        assertThat(second).isEmpty();
        assertThat(tool.received()).hasSize(afterFirst);
    }

    @Test
    void stopsAtTheFirstRateLimitedReply() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains).rateLimitingAfter(1);

        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).isEmpty();
        assertThat(tool.received()).hasSize(2);
        assertThat(infoLines()).anyMatch(line -> line.contains("rate"));
    }

    @Test
    void confirmsAndReportsAHitWhoseReplySaysTheRateLimitQuotaIsSpent() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains).servingTheHomePageOnLoopback()
                .spendingQuotaFrom(HIT_REPLY);

        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).singleElement().satisfies(issue -> {
            assertThat(issue.confidence()).isEqualTo(AuditIssueConfidence.FIRM);
            assertThat(issue.requestResponses()).extracting(SsrfFilterBypassCheckTest::urlArgument).containsExactly(
                    "http://127.0.0.1:8191/", "http://[::ffff:7f00:1]:8191/", "http://[::ffff:c633:6407]/");
        });
        assertThat(tool.received()).hasSize(HIT_REPLY + CONFIRMATIONS);
    }

    @Test
    void stopsProbingOnceAReplyWithoutAHitSaysTheRateLimitQuotaIsSpent() {
        tool.refusing(FilteringFetchTool.DOTTED_ONLY_FILTER::contains).spendingQuotaFrom(1);

        List<AuditIssue> issues = audit(FETCH_CALL, URL_FIELD, Optional.of(tool.collaborator()));

        assertThat(issues).isEmpty();
        assertThat(tool.received()).hasSize(1);
        assertThat(infoLines()).anyMatch(line -> line.contains("rate limit"));
    }

    private List<AuditIssue> audit(String body, String fieldName, Optional<CollaboratorClient> client) {
        return new CheckUnderTest(client).audit(body, fieldName);
    }

    private List<String> infoLines() {
        return eventLog.snapshot().stream().filter(entry -> entry.level() == McpEventLog.Level.INFO)
                .map(McpEventLog.LogEntry::message).toList();
    }

    private final class CheckUnderTest {

        private final SsrfFilterBypassCheck check;
        private final SettlingLateIssues late;

        CheckUnderTest(Optional<CollaboratorClient> client) {
            this(client, SsrfProbeSchemes.HTTP_ONLY);
        }

        CheckUnderTest(Optional<CollaboratorClient> client, SsrfProbeSchemes schemes) {
            CollaboratorWatch watch = TestWatches.immediate(() -> client);
            this.late = new SettlingLateIssues(watch);
            this.check = new SsrfFilterBypassCheck(eventLog, watch, late, BurpNativeJsonRpcFields.ABSENT,
                    () -> schemes);
        }

        List<AuditIssue> audit(String body, String fieldName) {
            return audit(body, fieldName, ENDPOINT);
        }

        List<AuditIssue> audit(String body, String fieldName, String endpoint) {
            HttpRequest request = McpCallFields.mcpRequest(endpoint, body);
            HttpRequestResponse base = HttpRequestResponse.httpRequestResponse(request, HttpResponse.httpResponse(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\n\r\n{\"jsonrpc\":\"2.0\",\"id\":6,\"result\":{}}"));
            List<AuditIssue> issues = new ArrayList<>(
                    check.audit(base, McpCallFields.field(request, fieldName), tool.http()));
            assertThat(issues).as("the audit returns before any Collaborator interaction is read").isEmpty();
            issues.addAll(late.settle(check));
            return issues;
        }
    }

    private static String described(HttpRequest request) {
        return request.method().equals("GET") ? "GET " + request.path() : "tools/call " + urlArgument(request);
    }

    private static String urlArgument(HttpRequestResponse exchange) {
        return urlArgument(exchange.request());
    }

    private static String urlArgument(HttpRequest request) {
        String body = request.bodyToString();
        int start = body.indexOf("\"url\":\"") + "\"url\":\"".length();
        String url = body.substring(start, body.indexOf('"', start));
        return url.replaceAll("/[a-z0-9]+\\." + FakeCollaborator.DOMAIN.replace(".", "\\.") + ".*", "/");
    }

    private static String port(String url) {
        return url.replaceAll(".*:(\\d+)/$", "$1");
    }
}
