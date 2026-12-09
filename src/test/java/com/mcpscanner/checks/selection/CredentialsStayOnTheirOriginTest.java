package com.mcpscanner.checks.selection;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.auth.AuthStrategy;
import com.mcpscanner.auth.OriginBoundAuth;
import com.mcpscanner.checks.api.AccessLedger;
import com.mcpscanner.checks.api.CheckCatalog;
import com.mcpscanner.checks.api.CheckRunner;
import com.mcpscanner.checks.api.CheckServices;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalListings;
import com.mcpscanner.checks.api.PrincipalRole;
import com.mcpscanner.checks.api.PrincipalRoster;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.HttpOrigin;
import com.mcpscanner.mcp.LaunchedSelections;
import com.mcpscanner.scan.McpInsertionPointProvider;
import com.mcpscanner.testutil.FakeMcpServer;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

class CredentialsStayOnTheirOriginTest {

    private static final String OTHER_SERVER = "http://127.0.0.1:9/mcp";
    private static final HttpOrigin CONNECTED_SERVER = new HttpOrigin("https", "connected.example", 443);
    private static final String CONNECTED_TOKEN = "Bearer connected-server-secret";
    private static final String CONNECTED_KEY = "connected-server-key";
    private static final String COMPARED_TOKEN = "Bearer compared-user-secret";
    private static final List<String> HELD = List.of("connected-server-secret", CONNECTED_KEY, "compared-user-secret");
    private static final String LIST = "{\"jsonrpc\":\"2.0\",\"id\":3,\"method\":\"tools/list\",\"params\":{}}";
    private static final String CALL = "{\"jsonrpc\":\"2.0\",\"id\":4,\"method\":\"tools/call\",\"params\":"
            + "{\"name\":\"" + SessionCredentialTarget.SELECTED_TOOL + "\",\"arguments\":{\"text\":\"hello\"}}}";

    private final SessionCredentialTarget target = new SessionCredentialTarget();
    private final LaunchedSelections selections = new LaunchedSelections();
    private final AuthStrategy connectedAuth = () -> Map.of("Authorization", CONNECTED_TOKEN, "X-Api-Key", CONNECTED_KEY);

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("catalogCheckIds")
    void aScanOfAnotherServerNeverCarriesTheConnectedServersOrAComparedUsersCredential(String checkId) {
        selections.remember(List.of(LIST, CALL));
        TargetHttp http = new TargetHttp(target);
        List<HttpRequestResponse> seeds = List.of(http.sendRequest(seed(LIST)), http.sendRequest(seed(CALL)));
        target.received.clear();

        new CheckRunner(http, new McpInsertionPointProvider()::provideInsertionPoints)
                .run(catalog().find(checkId).orElseThrow(), seeds);

        assertThat(target.received).flatMap(request -> List.copyOf(request.headers().values()))
                .noneMatch(value -> HELD.stream().anyMatch(value::contains));
    }

    static Stream<String> catalogCheckIds() {
        return CheckCatalog.discover(CheckServices.standalone()).all().stream()
                .map(check -> check.descriptor().id())
                .filter(id -> !id.startsWith("fixture"));
    }

    private CheckCatalog catalog() {
        PrincipalRoster roster = PrincipalRoster.of(Principal.primary(connectedAuth::headers),
                List.of(new Principal("bob", "bob", PrincipalRole.PEER, () -> Map.of("Authorization", COMPARED_TOKEN),
                        Optional.empty(), Map.of())));
        return CheckCatalog.discover(new CheckServices(McpEventLog.noop(),
                new OriginBoundAuth(() -> connectedAuth, () -> Set.of(CONNECTED_SERVER)), Optional::empty,
                Optional::empty, () -> roster, AccessLedger.noop(), PrincipalListings.unknown())
                .withScanSelections(selections));
    }

    private static HttpRequest seed(String body) {
        return HttpRequest.httpRequestFromUrl(OTHER_SERVER).withMethod("POST")
                .withHeader("Content-Type", "application/json")
                .withHeader("Accept", "application/json, text/event-stream")
                .withHeader("MCP-Protocol-Version", FakeMcpServer.LEGACY_VERSION)
                .withHeader("Mcp-Session-Id", SessionCredentialTarget.LIVE_SESSION)
                .withHeader("Authorization", SessionCredentialTarget.TOKEN)
                .withBody(body);
    }
}
