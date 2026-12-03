package com.mcpscanner.checks.catalog.sessionlifecycle;

import java.util.Optional;

record ToolCallTrial(Optional<SessionOnlyToolCall> proof, boolean refuted) {

    static ToolCallTrial untested() {
        return new ToolCallTrial(Optional.empty(), false);
    }

    static ToolCallTrial refutedBySessionOnlyRefusal() {
        return new ToolCallTrial(Optional.empty(), true);
    }

    static ToolCallTrial proven(SessionOnlyToolCall call) {
        return new ToolCallTrial(Optional.of(call), false);
    }
}
