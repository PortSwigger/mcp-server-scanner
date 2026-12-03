package com.mcpscanner.mcp;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.MissingNode;
import com.fasterxml.jackson.databind.node.ObjectNode;

import java.util.Objects;
import java.util.Optional;

public record ScannedToolCall(String name, ObjectNode arguments) {

    public ScannedToolCall {
        Objects.requireNonNull(name, "name");
        arguments = arguments.deepCopy();
    }

    public static Optional<ScannedToolCall> in(String body) {
        JsonNode params = toolCallParams(body);
        JsonNode arguments = params.path("arguments");
        return params.path("name").isTextual()
                ? Optional.of(new ScannedToolCall(params.path("name").asText(),
                        arguments.isObject() ? (ObjectNode) arguments : McpObjectMapper.INSTANCE.createObjectNode()))
                : Optional.empty();
    }

    private static JsonNode toolCallParams(String body) {
        try {
            JsonNode message = McpObjectMapper.INSTANCE.readTree(body == null ? "" : body);
            return message != null && McpMethods.TOOLS_CALL.equals(message.path("method").asText())
                    ? message.path("params") : MissingNode.getInstance();
        } catch (JsonProcessingException unreadable) {
            return MissingNode.getInstance();
        }
    }

    @Override
    public ObjectNode arguments() {
        return arguments.deepCopy();
    }
}
