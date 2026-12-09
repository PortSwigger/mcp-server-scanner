package com.mcpscanner.checks.catalog.ssrffilterbypass;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class PortDependenceTest {

    private static final int TARGET_PORT = 8191;
    private static final String FETCH_CALL = "{\"jsonrpc\":\"2.0\",\"id\":6,\"method\":\"tools/call\",\"params\":{"
            + "\"name\":\"fetch\",\"arguments\":{\"url\":\"https://docs.example.test/a\"}}}";
    private static final String CLOSED_PORT_URL = "http://localhost:1/";

    private final FilteringFetchTool tool = new FilteringFetchTool().refusing(host -> false);

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @Test
    void isShownWhenTheClosedPortAnswersDifferentlyAndTheTargetPortRepeats() {
        tool.failingToConnectWith(PortDependenceTest::refusedConnection);

        assertThat(shown()).isTrue();
    }

    @Test
    void isShownWhenTheTargetPortAnswersWithAPageAndTheClosedPortDoesNot() {
        tool.failingToConnectWith(url -> url.contains(":1/") ? "fetch failed" : "Website Error (404): Page not found");

        assertThat(shown()).isTrue();
    }

    @Test
    void isNotShownWhenANameResolutionErrorOnlyEchoesThePort() {
        tool.failingToConnectWith(url -> "HTTPConnectionPool(host='localhost', port=" + portOf(url)
                + "): Max retries exceeded with url: / (Caused by NameResolutionError(\"Failed to resolve "
                + "'localhost' ([Errno 8] nodename nor servname provided, or not known)\"))");

        assertThat(shown()).isFalse();
    }

    @Test
    void isNotShownWhenAFilterRefusalOnlyEchoesThePort() {
        tool.failingToConnectWith(url -> "blocked localhost -> ('::1', " + portOf(url) + ", 0, 0)");

        assertThat(shown()).isFalse();
    }

    @Test
    void isShownOverHttpsWhenTheClosedPortRefusesTheConnection() {
        tool.failingToConnectWith(PortDependenceTest::refusedConnection);

        assertThat(shown("https")).isTrue();
        assertThat(tool.received()).extracting(request -> request.bodyToString().contains("https://localhost:1/"))
                .contains(true);
    }

    @Test
    void isNotShownOverHttpsWhenAFilterRefusalOnlyEchoesThePort() {
        tool.failingToConnectWith(url -> "blocked localhost -> ('::1', " + portOf(url) + ", 0, 0)");

        assertThat(shown("https")).isFalse();
    }

    @Test
    void isNotShownWhenTheClosedPortProbeGetsNoAnswer() {
        tool.failingToConnectWith(PortDependenceTest::refusedConnection).notAnswering(CLOSED_PORT_URL::equals);

        assertThat(shown()).isFalse();
    }

    @Test
    void isNotShownWhenTheClosedPortAnswersAlike() {
        tool.failingToConnectWith(url -> "fetch failed");

        assertThat(shown()).isFalse();
    }

    @Test
    void isNotShownWhenTheTargetPortReplyDoesNotRepeat() {
        tool.failingToConnectWith(url -> "registered webhook " + tool.received().size());

        assertThat(shown()).isFalse();
    }

    @Test
    void isNotShownWhenTheRepeatOnTheTargetPortGetsNoAnswer() {
        FieldSender sender = sender();
        tool.failingToConnectWith(PortDependenceTest::refusedConnection);
        Lead lead = Lead.send(sender, LoopbackName.LOCALHOST, TARGET_PORT, "http");
        tool.notAnswering(("http://localhost:" + TARGET_PORT + "/")::equals);

        assertThat(PortDependence.shown(sender, lead, TARGET_PORT)).isFalse();
    }

    private static String refusedConnection(String url) {
        return "connect ECONNREFUSED ::1:" + portOf(url);
    }

    private static String portOf(String url) {
        return url.replaceAll(".*:(\\d+)/$", "$1");
    }

    private boolean shown() {
        return shown("http");
    }

    private boolean shown(String scheme) {
        FieldSender sender = sender();
        return PortDependence.shown(sender, Lead.send(sender, LoopbackName.LOCALHOST, TARGET_PORT, scheme),
                TARGET_PORT);
    }

    private FieldSender sender() {
        HttpRequest request = McpCallFields.mcpRequest("http://mcp.example.test:8191/mcp", FETCH_CALL);
        return new FieldSender(McpCallFields.field(request, "MCP field: params.arguments.url"), tool.http());
    }
}
