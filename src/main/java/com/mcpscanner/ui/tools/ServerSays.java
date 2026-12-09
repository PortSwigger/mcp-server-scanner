package com.mcpscanner.ui.tools;

import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.mcp.ToolAnnotations;

public final class ServerSays {

    public static final String COLUMN = "Server says";
    public static final String TOOL_COLUMN = "Tool";
    static final String DESTRUCTIVE = "Destructive";
    static final String NOT_READ_ONLY = "Not marked read-only";
    static final String READ_ONLY_BY_ANNOTATION = "Marked read-only, name suggests a write";

    private ServerSays() {
    }

    public static String of(McpToolDefinition tool) {
        return switch (tool.annotations().classify()) {
            case DESTRUCTIVE -> DESTRUCTIVE;
            case NOT_SPECIFIED -> NOT_READ_ONLY;
            case READ_ONLY -> READ_ONLY_BY_ANNOTATION;
        };
    }
}
