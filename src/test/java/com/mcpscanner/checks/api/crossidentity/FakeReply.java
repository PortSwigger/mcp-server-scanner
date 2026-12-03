package com.mcpscanner.checks.api.crossidentity;

import com.mcpscanner.mcp.McpObjectMapper;

import java.util.LinkedHashMap;
import java.util.Map;

public record FakeReply(int status, String body, Map<String, String> headers) {

    private static final String CONTENT_TYPE = "Content-Type";

    public static FakeReply result(String text) {
        return json("{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\""
                + text + "\"}]}}");
    }

    public static FakeReply data(String json) {
        return json("{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"content\":[{\"type\":\"text\",\"text\":"
                + McpObjectMapper.INSTANCE.valueToTree(json) + "}]}}");
    }

    public static FakeReply toolError(String text) {
        return json("{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"isError\":true,\"content\":[{\"type\":\"text\","
                + "\"text\":\"" + text + "\"}]}}");
    }

    public static FakeReply rpcError(int code, String message) {
        return json("{\"jsonrpc\":\"2.0\",\"id\":7,\"error\":{\"code\":" + code + ",\"message\":\"" + message + "\"}}");
    }

    public static FakeReply resource(String text) {
        return json("{\"jsonrpc\":\"2.0\",\"id\":7,\"result\":{\"contents\":[{\"uri\":\"x\",\"text\":\"" + text + "\"}]}}");
    }

    public static FakeReply status(int status, String body) {
        return new FakeReply(status, body, Map.of());
    }

    public static FakeReply unauthorized() {
        return new FakeReply(401, "{\"error\":\"unauthorized\"}", Map.of());
    }

    public static FakeReply sessionNotFound() {
        return new FakeReply(404, "{\"error\":\"Session not found\"}", Map.of());
    }

    public static FakeReply initialized(String sessionId) {
        String body = "{\"jsonrpc\":\"2.0\",\"id\":\"i\",\"result\":{\"protocolVersion\":\"2025-06-18\"}}";
        return sessionId == null ? new FakeReply(200, body, Map.of())
                : new FakeReply(200, body, Map.of("Mcp-Session-Id", sessionId));
    }

    public static FakeReply accepted() {
        return new FakeReply(202, "", Map.of());
    }

    public static FakeReply json(String body) {
        return new FakeReply(200, body, Map.of());
    }

    public FakeReply streamed() {
        Map<String, String> streamHeaders = new LinkedHashMap<>(headers);
        streamHeaders.put(CONTENT_TYPE, "text/event-stream");
        return new FakeReply(status, "event: message\ndata: " + body + "\n\n", streamHeaders);
    }

    public String raw() {
        Map<String, String> rawHeaders = new LinkedHashMap<>(Map.of(CONTENT_TYPE, "application/json"));
        rawHeaders.putAll(headers);
        StringBuilder raw = new StringBuilder("HTTP/1.1 ").append(status).append(" X\r\n");
        rawHeaders.forEach((name, value) -> raw.append(name).append(": ").append(value).append("\r\n"));
        return raw.append("\r\n").append(body).toString();
    }
}
