package com.mcpscanner.checks.catalog.sessionlifecycle;

import com.fasterxml.jackson.databind.node.JsonNodeFactory;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.mcpscanner.core.protocol.McpRequests;
import com.mcpscanner.mcp.McpMethods;
import com.mcpscanner.mcp.ScannedToolCall;

import java.util.concurrent.atomic.AtomicLong;

final class ToolCallRequests {

    private static final long FIRST_ID = 1_000;

    private final AtomicLong ids = new AtomicLong(FIRST_ID);

    McpRequests.Request toolsList(String version, String sessionId) {
        return McpRequests.httpPost(McpMethods.TOOLS_LIST, version, sessionId, "{}", ids.incrementAndGet());
    }

    McpRequests.Request call(String version, String sessionId, ScannedToolCall call) {
        return McpRequests.httpPost(McpMethods.TOOLS_CALL, version, sessionId, params(call), ids.incrementAndGet());
    }

    private static String params(ScannedToolCall call) {
        ObjectNode params = JsonNodeFactory.instance.objectNode().put("name", call.name());
        params.set("arguments", call.arguments());
        return params.toString();
    }
}
