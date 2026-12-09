package com.mcpscanner.client;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.auth.BearerTokenAuthStrategy;
import com.mcpscanner.config.ClientIdentityProvider;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

@Timeout(30)
class LegacySseHandOverTest {

    private final List<HttpRequestResponse> handedOver = new CopyOnWriteArrayList<>();
    private final IsolatedCatalogDiscovery discovery = new IsolatedCatalogDiscovery(McpEventLog.noop(),
            ClientIdentityProvider.defaults(), new JdkProtocolHttpTransport(McpHttpClients.upstream()),
            ScannerSessionSettings.defaults(), handedOver::add);
    private RawLegacySseServer server;

    @BeforeEach
    void start() throws IOException {
        MontoyaTestFactory.install();
        server = new RawLegacySseServer();
    }

    @AfterEach
    void stop() throws IOException {
        server.close();
    }

    @Test
    void eachAnsweredRequestIsHandedOverOnceAsItsPostThenTheStreamEventThatAnsweredIt() throws IOException {
        RecordedCatalog recorded = discover();

        assertThat(handedOver).hasSizeGreaterThanOrEqualTo(4);
        assertThat(handedOver.size() % 2).isZero();
        IntStream.range(0, handedOver.size() / 2).forEach(pair -> {
            assertThat(handedOver.get(2 * pair).request().method()).isEqualTo("POST");
            assertThat(handedOver.get(2 * pair + 1).request().method()).isEqualTo("GET");
        });
        assertThat(postedIds()).doesNotHaveDuplicates().contains("1");
        assertThat(evidenceBytes(handedOver)).containsSubsequence(evidenceBytes(recorded.toolsList()));
    }

    @Test
    void handedOverSseExchangesAddressTheTargetAndCarryNoScannerSentinels() {
        discover();

        assertThat(handedOver).isNotEmpty().allSatisfy(item -> {
            assertThat(item.request().url()).startsWith(server.endpoint().replace("/sse", "/"));
            assertThat(text(item.request().toByteArray())).doesNotContainIgnoringCase("X-Mcp-Scanner-");
        });
    }

    @Test
    void aPostTheStreamNeverAnswersIsNotHandedOver() {
        discover();

        assertThat(handedOver).isNotEmpty()
                .noneMatch(item -> item.request().bodyToString().contains("notifications/initialized"));
    }

    private RecordedCatalog discover() {
        return discovery.discoverRecorded(new McpServerConfig(server.endpoint(), TransportType.SSE,
                new BearerTokenAuthStrategy("bob")));
    }

    private List<String> postedIds() throws IOException {
        List<String> ids = new java.util.ArrayList<>();
        for (HttpRequestResponse item : handedOver) {
            if (item.request().method().equals("POST")) {
                JsonNode message = McpObjectMapper.INSTANCE.readTree(item.request().bodyToString());
                ids.add(message.path("id").toString());
            }
        }
        return ids;
    }

    private static List<String> evidenceBytes(List<HttpRequestResponse> items) {
        return items.stream().map(item -> text(item.request().toByteArray()) + text(item.response().toByteArray()))
                .toList();
    }

    private static String text(burp.api.montoya.core.ByteArray bytes) {
        return new String(bytes.getBytes(), StandardCharsets.ISO_8859_1);
    }
}
