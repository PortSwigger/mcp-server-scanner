package com.mcpscanner.mcp;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

public interface ScanSelections {

    ScanSelections NONE = seedBody -> List.of();

    List<String> requestsScannedWith(String seedBody);

    default List<ScannedToolCall> toolCallsScannedWith(String seedBody) {
        Map<String, ScannedToolCall> calls = new LinkedHashMap<>();
        requestsScannedWith(seedBody).stream().map(ScannedToolCall::in).flatMap(Optional::stream)
                .forEach(call -> calls.putIfAbsent(call.name(), call));
        return List.copyOf(calls.values());
    }
}
