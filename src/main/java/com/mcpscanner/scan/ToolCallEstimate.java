package com.mcpscanner.scan;

import java.util.Map;
import java.util.Optional;

public record ToolCallEstimate(Map<String, Integer> perTool) {

    public static final ToolCallEstimate NONE = new ToolCallEstimate(Map.of());

    public ToolCallEstimate {
        perTool = Map.copyOf(perTool);
    }

    public boolean known() {
        return !perTool.isEmpty();
    }

    public Optional<Integer> about(String tool) {
        return Optional.ofNullable(perTool.get(tool));
    }
}
