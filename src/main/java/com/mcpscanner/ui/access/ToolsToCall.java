package com.mcpscanner.ui.access;

import com.mcpscanner.access.mining.MiningCall;
import com.mcpscanner.access.mining.ToolGate;
import com.mcpscanner.mcp.McpToolDefinition;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

record ToolsToCall(List<String> names, Map<String, String> firstWriteArguments) {

    ToolsToCall {
        names = List.copyOf(names);
        firstWriteArguments = Collections.unmodifiableMap(new LinkedHashMap<>(firstWriteArguments));
    }

    static ToolsToCall of(List<McpToolDefinition> tools) {
        Map<String, String> firstWrites = new LinkedHashMap<>();
        tools.stream().filter(ToolGate::writes).map(MiningCall.ToolCall::first)
                .forEach(call -> firstWrites.put(call.tool().name(), call.shownArguments()));
        return new ToolsToCall(tools.stream().map(McpToolDefinition::name).toList(), firstWrites);
    }

    List<String> mayWrite() {
        return List.copyOf(firstWriteArguments.keySet());
    }

    boolean writes() {
        return !firstWriteArguments.isEmpty();
    }

    boolean isEmpty() {
        return names.isEmpty();
    }
}
