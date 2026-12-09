package com.mcpscanner.client;

import com.mcpscanner.auth.NoAuthStrategy;
import com.mcpscanner.core.protocol.McpResponses.Reply;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.capability.GatedMethod;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class McpClientManagerCapabilityProbeTest {

    private final McpScannerSession session = mock(McpScannerSession.class);
    private final McpClientManager manager = new McpClientManager(McpEventLog.noop(), session);

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
        when(session.resolvedEndpoint()).thenReturn("https://example.test/mcp");
        when(session.catalog(anyString(), eq(null))).thenAnswer(invocation -> catalogReply(invocation.getArgument(0)));
        when(session.admissionEnvelope()).thenReturn(Map.of("result", Map.of("capabilities", Map.of())));
    }

    @Test
    void connectsWithoutProbingUnlessAProbeIsInstalled() {
        ConnectResult result = connect();

        assertThat(result.answeredCapabilities()).isEmpty();
        verify(session, never()).call(anyString(), anyString());
    }

    @Test
    void carriesWhatTheInstalledProbeFound() {
        manager.probeCapabilitiesWith((probed, catalog) -> Set.of(GatedMethod.LOGGING));

        assertThat(connect().answeredCapabilities()).containsExactly(GatedMethod.LOGGING);
    }

    private ConnectResult connect() {
        return manager.connect(new McpServerConfig("https://example.test/mcp", TransportType.MODERN_HTTP,
                new NoAuthStrategy()));
    }

    private static Reply catalogReply(String method) {
        String key = switch (method) {
            case "tools/list" -> "tools";
            case "resources/list" -> "resources";
            case "resources/templates/list" -> "resourceTemplates";
            default -> "prompts";
        };
        return new Reply(2, Map.of(key, List.of()), Map.of());
    }
}
