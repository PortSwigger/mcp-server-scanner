package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessItem;
import com.mcpscanner.mcp.McpResourceDefinition;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.mcp.ToolAnnotations;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;

class AccessTicksTest {

    private final AccessTicks ticks = new AccessTicks();

    @Test
    void anUnannotatedToolNamedLikeAReadStartsTicked() {
        assertThat(ticks.callsTool(unannotated("get_note"))).isTrue();
        assertThat(ticks.callsTool(new McpToolDefinition("list_notes", "", "{}", List.of(),
                new ToolAnnotations(null, true, null, null, null)))).isTrue();
    }

    @Test
    void aToolThatNeedsOptInStartsUnticked() {
        assertThat(ticks.callsTool(unannotated("update_note"))).isFalse();
        assertThat(ticks.callsTool(unannotated("profile"))).isFalse();
        assertThat(ticks.callsTool(unannotated("delete_profile"))).isFalse();
        assertThat(ticks.callsTool(new McpToolDefinition("get_note", "", "{}", List.of(),
                new ToolAnnotations(null, false, null, null, null)))).isFalse();
    }

    @Test
    void aResourceStartsTicked() {
        assertThat(ticks.readsResource(new McpResourceDefinition("notes://alice", "alice", null, null))).isTrue();
    }

    @Test
    void chosenTicksStayForTheSameEndpointAndAreForgottenForADifferentOne() {
        ticks.connectedTo("http://localhost/mcp");
        ticks.tick(AccessItem.tool(unannotated("get_profile")), false);

        ticks.connectedTo("http://localhost/mcp");
        assertThat(ticks.callsTool(unannotated("get_profile"))).isFalse();

        ticks.connectedTo("http://other.example/mcp");
        assertThat(ticks.callsTool(unannotated("get_profile"))).isTrue();
    }

    @Test
    void aChosenTickOverridesTheDefaultAndTellsListeners() {
        AtomicInteger told = new AtomicInteger();
        ticks.addListener(told::incrementAndGet);

        ticks.tick(AccessItem.tool(unannotated("get_profile")), false);
        ticks.tick(AccessItem.tool(unannotated("delete_profile")), true);

        assertThat(ticks.callsTool(unannotated("get_profile"))).isFalse();
        assertThat(ticks.callsTool(unannotated("delete_profile"))).isTrue();
        assertThat(told).hasValue(2);
    }

    private static McpToolDefinition unannotated(String name) {
        return new McpToolDefinition(name, "", "{}");
    }
}
