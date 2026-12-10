package com.mcpscanner.cvetargets.burp;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicInteger;

final class LargeReplyMcpServer implements AutoCloseable {

    private static final String PATH = "/mcp";
    private static final ObjectMapper JSON = new ObjectMapper();
    private static final String TOOL = "{\"name\":\"read_report\",\"description\":\"Reads a report\","
            + "\"annotations\":{\"readOnlyHint\":true},\"inputSchema\":{\"type\":\"object\","
            + "\"properties\":{\"name\":{\"type\":\"string\"}},\"required\":[\"name\"]}}";

    private final HttpServer listener;
    private final ExecutorService handlers = Executors.newCachedThreadPool();
    private final String largeText;
    private final AtomicInteger largeReplies = new AtomicInteger();

    private LargeReplyMcpServer(HttpServer listener, int replyBytes) {
        this.listener = listener;
        this.largeText = "x".repeat(replyBytes);
        listener.setExecutor(handlers);
        listener.createContext(PATH, this::handle);
    }

    static LargeReplyMcpServer start(int replyBytes) {
        try {
            LargeReplyMcpServer server = new LargeReplyMcpServer(
                    HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0), replyBytes);
            server.listener.start();
            return server;
        } catch (IOException bindFailure) {
            throw new UncheckedIOException(bindFailure);
        }
    }

    String endpoint() {
        return "http://127.0.0.1:" + listener.getAddress().getPort() + PATH;
    }

    int largeReplies() {
        return largeReplies.get();
    }

    private void handle(HttpExchange exchange) {
        try (exchange) {
            byte[] body = exchange.getRequestBody().readAllBytes();
            if (!"POST".equals(exchange.getRequestMethod())) {
                exchange.sendResponseHeaders(405, -1);
                return;
            }
            JsonNode request = parsed(body);
            if (request == null || !request.has("id")) {
                exchange.sendResponseHeaders(202, -1);
                return;
            }
            byte[] reply = JSON.writeValueAsBytes(reply(request));
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, reply.length);
            exchange.getResponseBody().write(reply);
        } catch (IOException clientGone) {
            return;
        }
    }

    private ObjectNode reply(JsonNode request) throws IOException {
        ObjectNode reply = JSON.createObjectNode().put("jsonrpc", "2.0");
        reply.set("id", request.get("id"));
        String method = request.path("method").asText();
        switch (method) {
            case "initialize" -> reply.set("result", JSON.readTree("{\"protocolVersion\":\"2025-06-18\","
                    + "\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"large-reply\",\"version\":\"1\"}}"));
            case "ping" -> reply.set("result", JSON.createObjectNode());
            case "tools/list" -> reply.set("result", JSON.readTree("{\"tools\":[" + TOOL + "]}"));
            case "tools/call" -> {
                largeReplies.incrementAndGet();
                ObjectNode result = JSON.createObjectNode();
                result.putArray("content").addObject().put("type", "text").put("text", largeText);
                reply.set("result", result);
            }
            default -> reply.set("error", JSON.readTree("{\"code\":-32601,\"message\":\"Method not found\"}"));
        }
        return reply;
    }

    private static JsonNode parsed(byte[] body) {
        try {
            return JSON.readTree(new String(body, StandardCharsets.UTF_8));
        } catch (IOException notJson) {
            return null;
        }
    }

    @Override
    public void close() {
        listener.stop(0);
        handlers.shutdownNow();
    }
}
