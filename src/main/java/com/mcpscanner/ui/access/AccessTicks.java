package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessItem;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.access.mining.MiningSelection;
import com.mcpscanner.checks.api.AccessItemKey;
import com.mcpscanner.mcp.McpPromptDefinition;
import com.mcpscanner.mcp.McpResourceDefinition;
import com.mcpscanner.mcp.McpResourceTemplateDefinition;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.ui.widgets.EndpointScope;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;

final class AccessTicks implements MiningSelection {

    private static final boolean READ_WITHOUT_A_ROW = true;

    private final Map<AccessItemKey, Boolean> chosen = new ConcurrentHashMap<>();
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();
    private final EndpointScope scope = new EndpointScope();

    boolean ticked(AccessItem item) {
        return chosen.getOrDefault(item.key(), item.tickedByDefault());
    }

    void tick(AccessItem item, boolean ticked) {
        chosen.put(item.key(), ticked);
        listeners.forEach(Runnable::run);
    }

    void connectedTo(String endpoint) {
        if (scope.changesTo(endpoint)) {
            chosen.clear();
            listeners.forEach(Runnable::run);
        }
    }

    void addListener(Runnable listener) {
        listeners.add(listener);
    }

    List<AccessRow> tickedOf(List<AccessRow> rows) {
        return rows.stream().filter(row -> ticked(row.item())).toList();
    }

    @Override
    public boolean callsTool(McpToolDefinition tool) {
        return ticked(AccessItem.tool(tool));
    }

    @Override
    public boolean readsResource(McpResourceDefinition resource) {
        return ticked(AccessItem.resource(resource));
    }

    @Override
    public boolean getsPrompt(McpPromptDefinition prompt) {
        return READ_WITHOUT_A_ROW;
    }

    @Override
    public boolean readsTemplate(McpResourceTemplateDefinition template) {
        return READ_WITHOUT_A_ROW;
    }
}
