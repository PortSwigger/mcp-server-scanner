package com.mcpscanner.access.mining;

import com.mcpscanner.mcp.McpPromptDefinition;
import com.mcpscanner.mcp.McpResourceDefinition;
import com.mcpscanner.mcp.McpResourceTemplateDefinition;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.mcp.ToolSafety;

public final class ToolGate {

    private final MiningSelection selection;

    public ToolGate(MiningSelection selection) {
        this.selection = selection;
    }

    public boolean mayCall(McpToolDefinition tool) {
        return selection.callsTool(tool);
    }

    public boolean mayRead(McpResourceDefinition resource) {
        return selection.readsResource(resource);
    }

    public boolean mayRead(String uri) {
        return mayRead(new McpResourceDefinition(uri, uri, "", null));
    }

    public boolean mayGet(McpPromptDefinition prompt) {
        return selection.getsPrompt(prompt);
    }

    public boolean mayExpand(McpResourceTemplateDefinition template) {
        return selection.readsTemplate(template);
    }

    public static boolean takesMinedValues(McpToolDefinition tool) {
        return !writes(tool);
    }

    public static boolean writes(McpToolDefinition tool) {
        return !ToolSafety.readsOnly(tool);
    }
}
