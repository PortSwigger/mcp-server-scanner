package com.mcpscanner.checks.catalog.sessionlifecycle;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.mcp.ScannedToolCall;
import com.mcpscanner.mcp.ToolSafety;

import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;

final class SelectedToolChoice {

    private final Map<String, McpToolDefinition> listed;

    private SelectedToolChoice(Map<String, McpToolDefinition> listed) {
        this.listed = listed;
    }

    static Optional<ChosenTool> preferred(List<ScannedToolCall> selected, Optional<JsonNode> toolsListResult) {
        return new SelectedToolChoice(toolsListResult.map(ListedTools::in).orElse(Map.of())).preferred(selected);
    }

    private Optional<ChosenTool> preferred(List<ScannedToolCall> selected) {
        return selected.stream()
                .min(Comparator.comparing(this::preference))
                .map(call -> new ChosenTool(call, ToolSafety.mayWrite(definitionOf(call))));
    }

    private Preference preference(ScannedToolCall call) {
        McpToolDefinition tool = definitionOf(call);
        if (!ToolSafety.readsOnly(tool)) {
            return Preference.ANY_OTHER;
        }
        return needsNoArguments(tool) ? Preference.READ_WITHOUT_ARGUMENTS : Preference.READ;
    }

    private McpToolDefinition definitionOf(ScannedToolCall call) {
        return listed.getOrDefault(call.name(), new McpToolDefinition(call.name(), "", "{}"));
    }

    private static boolean needsNoArguments(McpToolDefinition tool) {
        JsonNode required = schema(tool).path("required");
        return !required.isArray() || required.isEmpty();
    }

    private static JsonNode schema(McpToolDefinition tool) {
        try {
            return McpObjectMapper.INSTANCE.readTree(tool.inputSchema());
        } catch (JsonProcessingException unreadable) {
            return McpObjectMapper.INSTANCE.createObjectNode();
        }
    }

    private enum Preference { READ_WITHOUT_ARGUMENTS, READ, ANY_OTHER }
}
