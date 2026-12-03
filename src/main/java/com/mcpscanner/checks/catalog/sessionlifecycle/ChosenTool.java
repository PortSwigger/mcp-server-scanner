package com.mcpscanner.checks.catalog.sessionlifecycle;

import com.mcpscanner.mcp.ScannedToolCall;

record ChosenTool(ScannedToolCall call, boolean mayWrite) {

    String name() {
        return call.name();
    }

    String arguments() {
        return call.arguments().toString();
    }
}
