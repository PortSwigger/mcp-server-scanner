package com.mcpscanner.checks.catalog.unadvertisedcapability;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.auth.NoAuthStrategy;
import com.mcpscanner.checks.api.CheckKind;
import com.mcpscanner.checks.api.CheckServices;
import com.mcpscanner.checks.api.HostSettlement;
import com.mcpscanner.checks.api.ImplementedKind;
import com.mcpscanner.http.CancellableHttp;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.LaunchedSelections;
import com.mcpscanner.testutil.MontoyaTestFactory;
import com.mcpscanner.testutil.ScriptedBurpHttp;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class UnadvertisedCapabilityCheckTest {

    private static final String PROMPTS = "{\"prompts\":[{\"name\":\"greet\",\"arguments\":[{\"name\":\"who\"}]}]}";
    private static final String RESOURCES = "{\"resources\":[{\"uri\":\"file:///notes.txt\",\"name\":\"notes\"}]}";
    private static final String TEMPLATES = "{\"resourceTemplates\":[]}";
    private static final String COMPLETION = "{\"completion\":{\"values\":[\"alice\"]}}";
    private static final String EVERY_CATALOG =
            "{\"tools\":[],\"resources\":[],\"resourceTemplates\":[],\"prompts\":[]}";
    private static final String ALL_ADVERTISED = "{\"tools\":{},\"prompts\":{},\"resources\":{\"subscribe\":true},"
            + "\"completions\":{},\"logging\":{}}";
    private static final List<String> NEVER_SENT = List.of("tools/call", "resources/read", "prompts/get");
    private static final String SEED = "{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\",\"params\":{}}";
    private static final List<String> SELECTED_PROMPT_AND_RESOURCE = List.of(SEED,
            "{\"jsonrpc\":\"2.0\",\"id\":8,\"method\":\"prompts/get\","
                    + "\"params\":{\"name\":\"greet\",\"arguments\":{\"who\":\"x\"}}}",
            "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"resources/read\",\"params\":{\"uri\":\"file:///notes.txt\"}}");

    private final McpEventLog log = new McpEventLog(null);
    private final LaunchedSelections selections = new LaunchedSelections();

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @Test
    void declaresAnInformationHostCheck() {
        UnadvertisedCapabilityCheck check = check();

        assertThat(check.descriptor().id()).isEqualTo("unadvertised-capability");
        assertThat(ImplementedKind.of(check)).isEqualTo(CheckKind.HOST);
        assertThat(check.descriptor().headlineSeverity()).isEqualTo(AuditIssueSeverity.INFORMATION);
    }

    @Test
    void reportsEachUnadvertisedCapabilityThatAnswered() {
        CapabilityServer server = hiddenHandlers(CapabilityServer.advertising("{\"tools\":{}}"));

        List<AuditIssue> issues = audit(server);

        assertThat(issues).singleElement().satisfies(issue -> {
            assertThat(issue.name()).isEqualTo(UnadvertisedCapabilityIssues.ISSUE_NAME);
            assertThat(issue.severity()).isEqualTo(AuditIssueSeverity.INFORMATION);
            assertThat(issue.detail()).contains("completions: completion/complete", "logging: logging/setLevel",
                    "resources.subscribe: resources/subscribe", "prompts: prompts/list", "resources: resources/list",
                    "was answered with an error");
            assertThat(issue.requestResponses()).hasSize(8);
        });
        assertThat(server.received()).contains("resources/unsubscribe").doesNotContain("tools/list")
                .doesNotContainAnyElementsOf(NEVER_SENT);
    }

    @Test
    void staysSilentWhenUndeclaredMethodsAreRefused() {
        CapabilityServer server = CapabilityServer.advertising("{}");

        assertThat(audit(server)).isEmpty();
        assertThat(server.received()).contains("logging/setLevel", "tools/list", "completion/complete",
                "resources/subscribe");
    }

    @Test
    void neverProbesAPromptOrResourceTheScanDidNotSelect() {
        CapabilityServer server = hiddenHandlers(CapabilityServer.advertising("{}"));
        ScriptedBurpHttp http = server.http();

        check().audit(server.base(http), http);

        assertThat(server.received()).contains("logging/setLevel", "prompts/list", "resources/list")
                .doesNotContain("completion/complete", "resources/subscribe");
        assertThat(log.snapshot()).extracting(McpEventLog.LogEntry::message)
                .anyMatch(line -> line.contains("the completion/complete probe") && line.contains("no prompt"))
                .anyMatch(line -> line.contains("the resources/subscribe probe") && line.contains("no resource"));
    }

    @Test
    void staysSilentOnAServerThatAnswersEveryMethodWithAnEmptyResult() {
        CapabilityServer server = CapabilityServer.advertising("{}").answeringUnknownMethodsWith("{}");

        assertThat(audit(server)).isEmpty();
        assertThat(server.received()).anyMatch(method -> method.startsWith("mcp-scanner/no-such-method-"));
    }

    @Test
    void staysSilentOnAServerThatAnswersEveryMethodWithTheSameCatalog() {
        CapabilityServer server = CapabilityServer.advertising("{}").answeringUnknownMethodsWith(EVERY_CATALOG);

        assertThat(audit(server)).isEmpty();
    }

    @Test
    void keepsADistinctlyShapedAnswerOnAServerThatAnswersUnknownMethods() {
        CapabilityServer server = CapabilityServer.advertising("{}").answeringUnknownMethodsWith("{}")
                .answering("prompts/list", PROMPTS).answering("completion/complete", COMPLETION);

        List<AuditIssue> issues = audit(server);

        assertThat(issues).singleElement().satisfies(issue -> assertThat(issue.detail())
                .contains("completion/complete", "prompts/list", "was also answered with a result")
                .doesNotContain("logging/setLevel returned"));
    }

    @Test
    void anUnansweredControlLeavesOnlyDistinctlyShapedAnswers() {
        CapabilityServer server = CapabilityServer.advertising("{}").answeringUnknownMethodsWith("{}")
                .failingUnknownMethodsWithStatus(502)
                .answering("prompts/list", PROMPTS).answering("completion/complete", COMPLETION);

        List<AuditIssue> issues = audit(server);

        assertThat(issues).singleElement().satisfies(issue -> assertThat(issue.detail())
                .contains("completion/complete", "got no JSON-RPC answer")
                .doesNotContain("logging/setLevel returned"));
    }

    @Test
    void neverProbesCompletionUnderAProtocolVersionWithoutTheCapability() {
        CapabilityServer server = hiddenHandlers(CapabilityServer.advertising("{}")).negotiating("2024-11-05");

        List<AuditIssue> issues = audit(server);

        assertThat(server.received()).doesNotContain("completion/complete");
        assertThat(issues).singleElement().satisfies(issue -> assertThat(issue.detail())
                .doesNotContain("completion/complete").contains("logging/setLevel"));
    }

    @Test
    void neverProbesAnAdvertisedCapability() {
        CapabilityServer server = hiddenHandlers(CapabilityServer.advertising(ALL_ADVERTISED));

        assertThat(audit(server)).isEmpty();
        assertThat(server.received()).containsExactly("initialize", "notifications/initialized", "DELETE");
    }

    @Test
    void closesTheProbeSessionAfterTheScanIsCancelled() {
        CapabilityServer server = hiddenHandlers(CapabilityServer.advertising("{}"));
        ScriptedBurpHttp http = server.http();
        HttpRequestResponse base = server.base(http);

        check().audit(base, new CancellableHttp(http,
                () -> server.received().contains("notifications/initialized")));

        assertThat(server.received()).containsExactly("initialize", "notifications/initialized", "DELETE");
    }

    @Test
    void stopsInconclusivelyWhenRateLimited() {
        CapabilityServer server = hiddenHandlers(CapabilityServer.advertising("{}"))
                .refusingWithStatus("resources/list", 429);
        ScriptedBurpHttp http = server.http();
        HttpRequestResponse base = server.base(http);

        assertThat(check().trials().get(0).run(base, http).settlement()).isEqualTo(HostSettlement.INCONCLUSIVE);
    }

    @Test
    void settlesWithoutProbingALegacySseMessageUrl() {
        CapabilityServer server = CapabilityServer.advertising("{}");
        ScriptedBurpHttp http = server.http();
        HttpRequestResponse base = server.base(http);
        HttpRequestResponse sse = HttpRequestResponse.httpRequestResponse(
                base.request().withPath("/messages?sessionId=abc"), base.response());

        assertThat(check().trials().get(0).run(sse, http).settlement()).isEqualTo(HostSettlement.SETTLED);
        assertThat(server.received()).isEmpty();
    }

    @Test
    void appliesOnlyToAnsweredRequests() {
        CapabilityServer server = CapabilityServer.advertising("{}");
        ScriptedBurpHttp http = server.http();
        HttpRequestResponse base = server.base(http);

        assertThat(check().trials().get(0).whyNotApplicable(base)).isEmpty();
        assertThat(check().trials().get(0).whyNotApplicable(
                HttpRequestResponse.httpRequestResponse(base.request(), null))).isPresent();
    }

    @Test
    void theFactoryBuildsTheCheck() {
        assertThat(new UnadvertisedCapabilityCheckFactory().create(CheckServices.standalone()).descriptor().id())
                .isEqualTo("unadvertised-capability");
    }

    private static CapabilityServer hiddenHandlers(CapabilityServer server) {
        return server.answering("prompts/list", PROMPTS).answering("resources/list", RESOURCES)
                .answering("resources/templates/list", TEMPLATES).answering("completion/complete", COMPLETION)
                .answering("logging/setLevel", "{}").answering("resources/subscribe", "{}")
                .answering("resources/unsubscribe", "{}").answering("tools/list", "{\"tools\":[]}");
    }

    private List<AuditIssue> audit(CapabilityServer server) {
        selections.remember(SELECTED_PROMPT_AND_RESOURCE);
        ScriptedBurpHttp http = server.http();
        return check().audit(server.base(http), http);
    }

    private UnadvertisedCapabilityCheck check() {
        CheckServices services = new CheckServices(log, NoAuthStrategy::new, Optional::empty, Optional::empty,
                com.mcpscanner.checks.api.PrincipalRoster::empty, com.mcpscanner.checks.api.AccessLedger.noop(),
                com.mcpscanner.checks.api.PrincipalListings.unknown()).withScanSelections(selections);
        return (UnadvertisedCapabilityCheck) new UnadvertisedCapabilityCheckFactory().create(services);
    }
}
