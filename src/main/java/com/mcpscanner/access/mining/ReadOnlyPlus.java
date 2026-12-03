package com.mcpscanner.access.mining;

import com.mcpscanner.mcp.McpPromptDefinition;
import com.mcpscanner.mcp.McpResourceDefinition;
import com.mcpscanner.mcp.McpResourceTemplateDefinition;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.mcp.ToolSafety;

import java.util.Set;

record ReadOnlyPlus(Set<String> optedInTools) implements MiningSelection {

    @Override
    public boolean callsTool(McpToolDefinition tool) {
        return ToolSafety.minable(tool, optedInTools);
    }

    @Override
    public boolean readsResource(McpResourceDefinition resource) {
        return true;
    }

    @Override
    public boolean getsPrompt(McpPromptDefinition prompt) {
        return true;
    }

    @Override
    public boolean readsTemplate(McpResourceTemplateDefinition template) {
        return true;
    }
}
