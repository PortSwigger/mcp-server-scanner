package com.mcpscanner.ui;

import com.mcpscanner.mcp.ToolSafety;
import com.mcpscanner.mcp.McpToolDefinition;

import java.util.List;

public final class DestructiveScanPolicy {

    private DestructiveScanPolicy() {
    }

    public static List<McpToolDefinition> nonReadOnly(List<McpToolDefinition> selected) {
        return selected.stream()
                .filter(ToolSafety::mayWrite)
                .toList();
    }

    public static boolean requiresConfirmation(List<McpToolDefinition> selected, boolean dontAskAgain) {
        return !dontAskAgain && !nonReadOnly(selected).isEmpty();
    }
}
