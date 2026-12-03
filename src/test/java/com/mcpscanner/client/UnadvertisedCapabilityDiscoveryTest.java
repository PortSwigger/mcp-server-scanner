package com.mcpscanner.client;

import com.mcpscanner.core.protocol.McpResponses.Reply;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.McpPromptDefinition;
import com.mcpscanner.mcp.McpResourceDefinition;
import com.mcpscanner.mcp.PromptArgument;
import com.mcpscanner.mcp.ServerMetadata;
import com.mcpscanner.mcp.capability.GatedMethod;
import com.mcpscanner.performance.RequestBudgets;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.startsWith;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockingDetails;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class UnadvertisedCapabilityDiscoveryTest {

    private static final Reply METHOD_NOT_FOUND = new Reply(1, null, Map.of("code", -32601, "message", "Method not found"));
    private static final Reply EMPTY = new Reply(1, Map.of(), null);
    private static final Reply COMPLETED = new Reply(1, Map.of("completion", Map.of("values", List.of("alice"))), null);

    private final McpScannerSession session = mock(McpScannerSession.class);
    private final UnadvertisedCapabilityDiscovery discovery = new UnadvertisedCapabilityDiscovery(McpEventLog.noop());

    @Test
    void findsAnUnadvertisedCompletionThatAnswers() {
        when(session.call(anyString(), anyString())).thenReturn(METHOD_NOT_FOUND);
        when(session.call(eq("completion/complete"), anyString())).thenReturn(COMPLETED);

        assertThat(discovery.answered(session, catalog(Map.of()))).containsExactly(GatedMethod.COMPLETION);
    }

    @Test
    void connectSendsNothingThatChangesServerState() {
        when(session.call(anyString(), anyString())).thenReturn(EMPTY);

        discovery.answered(session, catalog(Map.of()));

        verify(session, never()).call(eq("logging/setLevel"), anyString());
        verify(session, never()).call(eq("resources/subscribe"), anyString());
    }

    @Test
    void aServerThatAnswersEveryMethodWithTheSameResultAddsNothing() {
        when(session.call(anyString(), anyString())).thenReturn(COMPLETED);

        assertThat(discovery.answered(session, catalog(Map.of()))).isEmpty();
        verify(session).call(startsWith("mcp-scanner/no-such-method-"), eq("{}"));
    }

    @Test
    void sendsNoControlWhenNothingAnswered() {
        when(session.call(anyString(), anyString())).thenReturn(METHOD_NOT_FOUND);

        assertThat(discovery.answered(session, catalog(Map.of()))).isEmpty();
        verify(session, never()).call(startsWith("mcp-scanner/"), anyString());
    }

    @Test
    void neverProbesAnAdvertisedCapability() {
        discovery.answered(session, catalog(Map.of("completions", Map.of(), "logging", Map.of(),
                "resources", Map.of("subscribe", true))));

        verify(session, never()).call(anyString(), anyString());
    }

    @Test
    void staysWithinItsConnectBudgetWhenEveryFamilyAnswers() {
        when(session.call(anyString(), anyString())).thenReturn(METHOD_NOT_FOUND);
        when(session.call(eq("completion/complete"), anyString())).thenReturn(COMPLETED);

        discovery.answered(session, catalog(Map.of()));

        RequestBudgets.assertWithin("Unadvertised capability probes at connect, every family answering",
                mockingDetails(session).getInvocations().stream()
                        .filter(invocation -> invocation.getMethod().getName().equals("call"))
                        .map(invocation -> String.valueOf(invocation.getArguments()[0])).toList());
    }

    @Test
    void aFailedCallIsNoAnswer() {
        when(session.call(anyString(), anyString())).thenThrow(new IllegalStateException("closed"));

        assertThat(discovery.answered(session, catalog(Map.of()))).isEmpty();
    }

    private static ConnectResult catalog(Map<String, Object> capabilities) {
        return new ConnectResult(List.of(),
                List.of(new McpResourceDefinition("file:///notes.txt", "notes", "", "text/plain")), List.of(),
                List.of(new McpPromptDefinition("greet", "", List.of(new PromptArgument("who", "", true)))),
                new ServerMetadata(Map.of(), "", capabilities));
    }
}
