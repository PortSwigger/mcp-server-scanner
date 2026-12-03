package com.mcpscanner.checks.catalog.sessionlifecycle;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.mcp.ToolAnnotations;

import java.util.List;
import java.util.Map;
import java.util.function.Function;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

final class ListedTools {

    private ListedTools() {
    }

    static Map<String, McpToolDefinition> in(JsonNode toolsListResult) {
        return StreamSupport.stream(toolsListResult.path("tools").spliterator(), false)
                .filter(tool -> tool.path("name").isTextual())
                .map(ListedTools::definition)
                .collect(Collectors.toMap(McpToolDefinition::name, Function.identity(), (first, second) -> first));
    }

    private static McpToolDefinition definition(JsonNode tool) {
        return new McpToolDefinition(tool.path("name").asText(), tool.path("description").asText(""),
                tool.path("inputSchema").toString(), List.of(), annotations(tool.path("annotations")));
    }

    private static ToolAnnotations annotations(JsonNode annotations) {
        return new ToolAnnotations(annotations.path("title").textValue(), hint(annotations, "readOnlyHint"),
                hint(annotations, "destructiveHint"), hint(annotations, "idempotentHint"),
                hint(annotations, "openWorldHint"));
    }

    private static Boolean hint(JsonNode annotations, String name) {
        JsonNode hint = annotations.path(name);
        return hint.isBoolean() ? hint.booleanValue() : null;
    }
}
