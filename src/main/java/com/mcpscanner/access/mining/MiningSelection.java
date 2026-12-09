package com.mcpscanner.access.mining;

import com.mcpscanner.mcp.McpPromptDefinition;
import com.mcpscanner.mcp.McpResourceDefinition;
import com.mcpscanner.mcp.McpResourceTemplateDefinition;
import com.mcpscanner.mcp.McpToolDefinition;

import java.util.Set;

public interface MiningSelection {

    boolean callsTool(McpToolDefinition tool);

    boolean readsResource(McpResourceDefinition resource);

    boolean getsPrompt(McpPromptDefinition prompt);

    boolean readsTemplate(McpResourceTemplateDefinition template);

    static MiningSelection readOnlyPlus(Set<String> optedInTools) {
        return new ReadOnlyPlus(Set.copyOf(optedInTools));
    }
}
