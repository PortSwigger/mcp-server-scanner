package com.mcpscanner.scan;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.mcp.McpPromptDefinition;

import java.util.Map;

public final class PromptDefaults {

    private PromptDefaults() {
    }

    public static ObjectNode arguments(McpPromptDefinition prompt) {
        ObjectNode arguments = McpObjectMapper.INSTANCE.createObjectNode();
        prompt.arguments().forEach(argument -> arguments.put(argument.name(),
                StringPlaceholder.forProperty(argument.name(), Map.of(), 0)));
        return arguments;
    }
}
