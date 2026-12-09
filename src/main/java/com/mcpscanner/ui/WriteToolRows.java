package com.mcpscanner.ui;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.scan.JsonSchemaDefaults;
import com.mcpscanner.scan.MinedArguments;
import com.mcpscanner.ui.tools.ServerSays;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

final class WriteToolRows {

    static final String MINED_VALUES = "Values marked (collected) are real IDs collected from the server's replies.";
    static final String ARGUMENTS = "Arguments";
    static final List<String> TOOL_COLUMNS = List.of(ServerSays.TOOL_COLUMN, ServerSays.COLUMN);
    static final List<String> ARGUMENT_COLUMNS = List.of(ServerSays.TOOL_COLUMN, ServerSays.COLUMN, ARGUMENTS);
    private static final String NO_ARGUMENTS = "(no arguments)";

    private WriteToolRows() {
    }

    static List<List<String>> tools(List<McpToolDefinition> writes) {
        return writes.stream().map(tool -> List.of(tool.name(), ServerSays.of(tool))).toList();
    }

    static List<List<String>> withArguments(List<McpToolDefinition> writes, MinedArguments mined) {
        return writes.stream().map(tool -> List.of(tool.name(), ServerSays.of(tool), arguments(tool, mined.of(tool))))
                .toList();
    }

    private static String arguments(McpToolDefinition tool, Set<String> mined) {
        List<String> values = new ArrayList<>();
        defaults(tool).fields().forEachRemaining(argument -> values.add(argument.getKey() + "="
                + text(argument.getValue()) + (mined.contains(argument.getKey()) ? " (collected)" : "")));
        return values.isEmpty() ? NO_ARGUMENTS : String.join(", ", values);
    }

    private static JsonNode defaults(McpToolDefinition tool) {
        try {
            return McpObjectMapper.INSTANCE.readTree(JsonSchemaDefaults.buildDefaultArgumentsJson(tool.inputSchema()));
        } catch (Exception unreadable) {
            return McpObjectMapper.INSTANCE.createObjectNode();
        }
    }

    private static String text(JsonNode value) {
        return value.isValueNode() ? value.asText() : value.toString();
    }
}
