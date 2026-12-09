package com.mcpscanner.checks.selection;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.auth.AuthStrategy;
import com.mcpscanner.checks.api.AccessLedger;
import com.mcpscanner.checks.api.CheckCatalog;
import com.mcpscanner.checks.api.CheckRunner;
import com.mcpscanner.checks.api.CheckServices;
import com.mcpscanner.checks.api.PrincipalListings;
import com.mcpscanner.checks.api.PrincipalRoster;
import com.mcpscanner.client.ConnectResult;
import com.mcpscanner.client.McpScannerSession;
import com.mcpscanner.client.UnadvertisedCapabilityDiscovery;
import com.mcpscanner.core.protocol.McpResponses.Reply;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.McpPromptDefinition;
import com.mcpscanner.mcp.McpResourceDefinition;
import com.mcpscanner.mcp.PromptArgument;
import com.mcpscanner.mcp.ServerMetadata;
import com.mcpscanner.mcp.LaunchedSelections;
import com.mcpscanner.scan.McpInsertionPointProvider;
import com.mcpscanner.testutil.FakeMcpServer;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.when;

class ScanCallsOnlySelectedItemsTest {

    private static final String ENDPOINT = "http://127.0.0.1:9/mcp";
    private static final String LIST = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{}}";
    private static final String CALL = "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":"
            + "{\"name\":\"" + SessionCredentialTarget.SELECTED_TOOL + "\",\"arguments\":{\"text\":\"hello\"}}}";

    private final SessionCredentialTarget target = new SessionCredentialTarget();
    private final LaunchedSelections selections = new LaunchedSelections();
    private final AuthStrategy auth = () -> Map.of("Authorization", SessionCredentialTarget.TOKEN);

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("catalogCheckIds")
    void aScanOfOneSelectedToolNeverCallsReadsOrGetsAnItemTheUserDidNotSelect(String checkId) {
        selections.remember(List.of(LIST, CALL));
        TargetHttp http = new TargetHttp(target);
        List<HttpRequestResponse> seeds = List.of(http.sendRequest(seed(LIST)), http.sendRequest(seed(CALL)));

        new CheckRunner(http, new McpInsertionPointProvider()::provideInsertionPoints)
                .run(catalog().find(checkId).orElseThrow(), seeds);

        assertThat(target.messages("tools/call")).map(call -> call.path("params").path("name").asText())
                .doesNotContainAnyElementsOf(SessionCredentialTarget.UNSELECTED_TOOLS);
        assertThat(target.messages("resources/read")).map(read -> read.path("params").path("uri").asText())
                .doesNotContain(SessionCredentialTarget.UNSELECTED_RESOURCE);
        assertThat(target.messages("prompts/get")).map(get -> get.path("params").path("name").asText())
                .doesNotContain(SessionCredentialTarget.UNSELECTED_PROMPT);
        assertThat(target.messages("completion/complete"))
                .map(complete -> complete.path("params").path("ref").path("name").asText())
                .doesNotContain(SessionCredentialTarget.UNSELECTED_PROMPT);
        assertThat(target.messages("resources/subscribe"))
                .map(subscribe -> subscribe.path("params").path("uri").asText())
                .doesNotContain(SessionCredentialTarget.UNSELECTED_RESOURCE);
    }

    @Test
    void connectNeverCallsReadsOrGetsAnItemNorChangesServerState() {
        McpScannerSession session = mock(McpScannerSession.class);
        when(session.call(anyString(), anyString())).thenReturn(new Reply(1, Map.of(), null));

        new UnadvertisedCapabilityDiscovery(McpEventLog.noop()).answered(session, everythingUnadvertised());

        assertThat(mockingDetails(session).getInvocations())
                .filteredOn(invocation -> invocation.getMethod().getName().equals("call"))
                .map(invocation -> String.valueOf(invocation.getArguments()[0]))
                .doesNotContain("tools/call", "resources/read", "prompts/get", "logging/setLevel",
                        "resources/subscribe");
    }

    static Stream<String> catalogCheckIds() {
        return CheckCatalog.discover(CheckServices.standalone()).all().stream()
                .map(check -> check.descriptor().id())
                .filter(id -> !id.startsWith("fixture"));
    }

    private CheckCatalog catalog() {
        return CheckCatalog.discover(new CheckServices(McpEventLog.noop(), () -> auth, Optional::empty,
                Optional::empty, PrincipalRoster::empty, AccessLedger.noop(), PrincipalListings.unknown())
                .withScanSelections(selections));
    }

    private static ConnectResult everythingUnadvertised() {
        return new ConnectResult(List.of(),
                List.of(new McpResourceDefinition(SessionCredentialTarget.UNSELECTED_RESOURCE, "s", "", "text/plain")),
                List.of(), List.of(new McpPromptDefinition(SessionCredentialTarget.UNSELECTED_PROMPT, "",
                        List.of(new PromptArgument("topic", "", true)))),
                new ServerMetadata(Map.of(), "", Map.of()));
    }

    private static HttpRequest seed(String body) {
        return HttpRequest.httpRequestFromUrl(ENDPOINT).withMethod("POST")
                .withHeader("Content-Type", "application/json")
                .withHeader("Accept", "application/json, text/event-stream")
                .withHeader("MCP-Protocol-Version", FakeMcpServer.LEGACY_VERSION)
                .withHeader("Mcp-Session-Id", SessionCredentialTarget.LIVE_SESSION)
                .withHeader("Authorization", SessionCredentialTarget.TOKEN)
                .withBody(body);
    }
}
