package com.mcpscanner.proxy;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.mcp.SseResponseParser;

import java.io.IOException;

final class AnsweringEvent {

    private final JsonNode expectedId;

    AnsweringEvent(String forwardedBody) {
        this.expectedId = SseResponseParser.expectedReplyId(forwardedBody);
    }

    boolean answers(String data) {
        try {
            JsonNode message = McpObjectMapper.INSTANCE.readTree(data);
            return expectedId.isArray() ? message != null && message.isArray() : isAnswer(message);
        } catch (IOException notJson) {
            return false;
        }
    }

    private boolean isAnswer(JsonNode message) {
        return message != null && message.isObject() && !message.has("method")
                && (message.has("result") || message.has("error"))
                && (expectedId.isNull() || expectedId.equals(message.get("id")));
    }
}
