package com.mcpscanner.scan;

import com.mcpscanner.mcp.McpToolDefinition;

import java.util.List;

public final class GeneratedArgumentNotes {

    private GeneratedArgumentNotes() {}

    public static List<String> of(List<McpToolDefinition> tools) {
        return tools.stream().flatMap(tool -> JsonSchemaDefaults.clampNotes(tool.inputSchema()).stream()
                .map(clamp -> "Arguments for " + tool.name() + " were reduced: " + clamp)).toList();
    }
}
