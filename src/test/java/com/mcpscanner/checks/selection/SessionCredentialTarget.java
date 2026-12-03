package com.mcpscanner.checks.selection;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.client.ProtocolHttpRequest;
import com.mcpscanner.client.ProtocolHttpResponse;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.testutil.FakeMcpServer;

import java.io.IOException;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

final class SessionCredentialTarget {

    static final String TOKEN = "Bearer valid";
    static final String LIVE_SESSION = "session-000000";
    static final String SELECTED_TOOL = "echo";
    static final Set<String> UNSELECTED_TOOLS = Set.of("get_account_details", "delete_everything");
    static final String UNSELECTED_RESOURCE = "file:///secrets.txt";
    static final String UNSELECTED_PROMPT = "summarise";

    private static final String TOOLS = "{\"tools\":["
            + "{\"name\":\"echo\",\"inputSchema\":{\"type\":\"object\",\"properties\":{\"text\":{\"type\":\"string\"}}}},"
            + "{\"name\":\"get_account_details\",\"inputSchema\":{\"type\":\"object\"},"
            + "\"annotations\":{\"readOnlyHint\":true}},"
            + "{\"name\":\"delete_everything\",\"inputSchema\":{\"type\":\"object\"}}]}";
    private static final String RESOURCES = "{\"resources\":[{\"uri\":\"" + UNSELECTED_RESOURCE + "\",\"name\":\"s\"}]}";
    private static final String PROMPTS = "{\"prompts\":[{\"name\":\"" + UNSELECTED_PROMPT
            + "\",\"arguments\":[{\"name\":\"topic\"}]}]}";

    final List<ProtocolHttpRequest> received = new ArrayList<>();
    private final Set<String> open = new HashSet<>(Set.of(LIVE_SESSION));
    private int issued;

    synchronized Optional<ProtocolHttpResponse> respond(ProtocolHttpRequest request) {
        received.add(request);
        String session = header(request, "Mcp-Session-Id");
        boolean credentialed = TOKEN.equals(header(request, "Authorization"));
        if ("DELETE".equals(request.method())) {
            open.remove(session);
            return Optional.of(FakeMcpServer.exchange(request, 200, Map.of(), ""));
        }
        String method = FakeMcpServer.method(request);
        if ("initialize".equals(method)) {
            return Optional.of(credentialed ? initialize(request) : unauthorized(request));
        }
        if (session == null) {
            return Optional.of(credentialed ? answer(request, method) : unauthorized(request));
        }
        if (!open.contains(session)) {
            return Optional.of(FakeMcpServer.exchange(request, 404, Map.of(), "Session not found"));
        }
        return Optional.of(answer(request, method));
    }

    List<JsonNode> messages(String method) {
        return received.stream().map(SessionCredentialTarget::message)
                .filter(message -> method.equals(message.path("method").asText())).toList();
    }

    private ProtocolHttpResponse initialize(ProtocolHttpRequest request) {
        String session = String.format("session-%06d", ++issued);
        open.add(session);
        return FakeMcpServer.exchange(request, 200, Map.of("Content-Type", List.of("application/json"),
                "Mcp-Session-Id", List.of(session)), FakeMcpServer.initializeReply(request));
    }

    private static ProtocolHttpResponse answer(ProtocolHttpRequest request, String method) {
        if (method == null || method.startsWith("notifications/")) {
            return FakeMcpServer.exchange(request, 202, Map.of(), "");
        }
        String result = switch (method) {
            case "tools/list" -> TOOLS;
            case "resources/list" -> RESOURCES;
            case "prompts/list" -> PROMPTS;
            case "tools/call" -> "{\"content\":[{\"type\":\"text\",\"text\":\"called\"}]}";
            default -> "{}";
        };
        return FakeMcpServer.exchange(request, 200, Map.of("Content-Type", List.of("application/json")),
                "{\"jsonrpc\":\"2.0\",\"id\":" + message(request).path("id") + ",\"result\":" + result + "}");
    }

    private static String header(ProtocolHttpRequest request, String name) {
        return request.headers().entrySet().stream().filter(header -> header.getKey().equalsIgnoreCase(name))
                .map(Map.Entry::getValue).findFirst().orElse(null);
    }

    private static ProtocolHttpResponse unauthorized(ProtocolHttpRequest request) {
        return FakeMcpServer.exchange(request, 401, Map.of("WWW-Authenticate", List.of("Bearer")), "");
    }

    private static JsonNode message(ProtocolHttpRequest request) {
        try {
            JsonNode message = request.hasBody() ? McpObjectMapper.INSTANCE.readTree(request.body()) : null;
            return message == null ? McpObjectMapper.INSTANCE.createObjectNode() : message;
        } catch (IOException unreadable) {
            return McpObjectMapper.INSTANCE.createObjectNode();
        }
    }
}
