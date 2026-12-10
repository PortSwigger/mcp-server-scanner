package com.mcpscanner;

import com.mcpscanner.auth.BearerTokenAuthStrategy;
import com.mcpscanner.client.ConnectResult;
import com.mcpscanner.client.McpServerConfig;
import com.mcpscanner.client.TransportType;
import com.mcpscanner.integration.McpCheckItSupport;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.scan.ScanInventory;
import com.mcpscanner.scan.request.GeneratedScan;
import com.mcpscanner.scan.request.ServerCapabilities;
import com.mcpscanner.testutil.LoopbackCollaborator;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.condition.EnabledIfEnvironmentVariable;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.within;
import static org.mockito.Mockito.when;

@EnabledIfEnvironmentVariable(named = "MCP_E2E_IT", matches = "1")
class WriteToolCallEstimateIT {

    private static final double TOLERANCE = 0.25;
    private static final Duration SCAN_BOUND = Duration.ofMinutes(3);

    @BeforeEach
    void installMontoya() {
        MontoyaTestFactory.install();
    }

    @ParameterizedTest(name = "{0}")
    @ValueSource(strings = {"delete_note", "get_deployment_config"})
    void theConfirmationsEstimateIsWithinAQuarterOfTheCallsTheServerReceives(String tool) throws Exception {
        try (McpCheckItSupport.RunningServer server = McpCheckItSupport.startServer();
             LoopbackCollaborator collaborator = LoopbackCollaborator.start();
             WiredExtension extension = WiredExtension.sendingThroughTheJdkClient()) {
            when(extension.api().collaborator().createClient()).thenReturn(collaborator);
            ConnectResult connected = connect(extension, server);
            GeneratedScan scan = extension.planner(new ServerCapabilities(connected.serverMetadata().capabilities(),
                    connected.answeredCapabilities())).planSelection(ScanInventory.toolsOnly(only(connected, tool)));
            var session = extension.connection().scannerSession();
            int estimate = extension.scanning().toolCalls()
                    .estimate(session.resolvedEndpoint(), scan, session.scannerHeaders()).about(tool).orElseThrow();
            clear(server);

            extension.scan(scan, SCAN_BOUND);

            long received = callsOf(server, tool);
            System.out.printf("ESTIMATE %s over %s: about %d, server received %d%n", tool, session.transportType(),
                    estimate, received);
            assertThat((double) estimate).isCloseTo(received, within(received * TOLERANCE));
        }
    }

    private static ConnectResult connect(WiredExtension extension, McpCheckItSupport.RunningServer server) {
        BearerTokenAuthStrategy alice = new BearerTokenAuthStrategy("alice-token");
        extension.access().authHolder().set(alice);
        return extension.connection().clientManager()
                .connect(new McpServerConfig(server.mcpEndpoint(), TransportType.AUTO, alice));
    }

    private static List<McpToolDefinition> only(ConnectResult connected, String tool) {
        return connected.tools().stream().filter(definition -> definition.name().equals(tool)).toList();
    }

    private static void clear(McpCheckItSupport.RunningServer server) throws Exception {
        HttpClient.newHttpClient().send(HttpRequest.newBuilder(log(server)).DELETE().build(),
                HttpResponse.BodyHandlers.discarding());
    }

    private static long callsOf(McpCheckItSupport.RunningServer server, String tool) throws Exception {
        String body = HttpClient.newHttpClient().send(HttpRequest.newBuilder(log(server)).GET().build(),
                HttpResponse.BodyHandlers.ofString()).body();
        long calls = 0;
        for (var entry : McpObjectMapper.INSTANCE.readTree(body)) {
            for (var message : entry.path("messages")) {
                if ("tools/call".equals(message.path("method").asText())
                        && tool.equals(message.path("params").path("name").asText())) {
                    calls++;
                }
            }
        }
        return calls;
    }

    private static URI log(McpCheckItSupport.RunningServer server) {
        return URI.create("http://" + McpCheckItSupport.HOST + ":" + server.port() + "/_test/requests");
    }
}
