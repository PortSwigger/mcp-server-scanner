package com.mcpscanner.access.mining;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

final class WriteCallScreen {

    private final WriteCallApproval approval;

    WriteCallScreen(WriteCallApproval approval) {
        this.approval = approval;
    }

    <K> Map<K, List<MiningCall>> approved(Map<K, List<MiningCall>> planned, Function<K, String> user) {
        WriteBatch writes = new WriteBatch(planned.entrySet().stream()
                .map(entry -> new WriteBatch.UserWrites(user.apply(entry.getKey()), writes(entry.getValue())))
                .toList());
        if (writes.isEmpty() || approval.approve(writes)) {
            return planned;
        }
        Map<K, List<MiningCall>> readsOnly = new LinkedHashMap<>();
        planned.forEach((key, calls) -> readsOnly.put(key, calls.stream().filter(call -> !writes(call)).toList()));
        return readsOnly;
    }

    private static List<MiningCall.ToolCall> writes(List<MiningCall> calls) {
        return calls.stream().filter(WriteCallScreen::writes).map(MiningCall.ToolCall.class::cast).toList();
    }

    private static boolean writes(MiningCall call) {
        return call instanceof MiningCall.ToolCall toolCall && ToolGate.writes(toolCall.tool());
    }
}
