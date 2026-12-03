package com.mcpscanner.ui.tools;

import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.mcp.ToolAnnotations;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class ServerSaysTest {

    @Test
    void namesWhatTheServersOwnAnnotationsSay() {
        assertThat(ServerSays.of(tool("delete_note", new ToolAnnotations(null, false, true, null, null))))
                .isEqualTo("Destructive");
        assertThat(ServerSays.of(new McpToolDefinition("update_email", "", "{}"))).isEqualTo("Not marked read-only");
        assertThat(ServerSays.of(tool("delete_all", new ToolAnnotations(null, true, null, null, null))))
                .isEqualTo("Marked read-only, name suggests a write");
    }

    private static McpToolDefinition tool(String name, ToolAnnotations annotations) {
        return new McpToolDefinition(name, "", "{}", List.of(), annotations);
    }
}
