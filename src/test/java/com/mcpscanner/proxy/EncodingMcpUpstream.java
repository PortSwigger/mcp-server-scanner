package com.mcpscanner.proxy;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.mcp.McpObjectMapper;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.zip.GZIPOutputStream;

final class EncodingMcpUpstream implements AutoCloseable {

    enum Reply { EVENT_STREAM, JSON }

    private final HttpServer server;
    private final Reply reply;
    private final boolean gzipsUnasked;
    private final List<String> acceptEncodings = new CopyOnWriteArrayList<>();

    EncodingMcpUpstream(Reply reply, boolean gzipsUnasked) throws IOException {
        this.reply = reply;
        this.gzipsUnasked = gzipsUnasked;
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/mcp", this::serve);
        server.start();
    }

    String endpoint() {
        return "http://127.0.0.1:" + server.getAddress().getPort() + "/mcp";
    }

    List<String> acceptEncodingsReceived() {
        return acceptEncodings;
    }

    static String answerTo(String id) {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id + ",\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"hi\"}]}}";
    }

    private void serve(HttpExchange exchange) throws IOException {
        try (exchange) {
            String acceptEncoding = exchange.getRequestHeaders().getFirst("Accept-Encoding");
            if (acceptEncoding != null) {
                acceptEncodings.add(acceptEncoding);
            }
            if (exchange.getRequestMethod().equals("DELETE")) {
                exchange.sendResponseHeaders(204, -1);
                return;
            }
            JsonNode request = McpObjectMapper.INSTANCE.readTree(exchange.getRequestBody());
            switch (request.path("method").asText()) {
                case "notifications/initialized" -> exchange.sendResponseHeaders(202, -1);
                case "initialize" -> {
                    exchange.getResponseHeaders().add("Mcp-Session-Id", "fixture-session");
                    send(exchange, "application/json", "{\"jsonrpc\":\"2.0\",\"id\":" + request.path("id")
                            + ",\"result\":{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{\"tools\":{}},"
                            + "\"serverInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}}");
                }
                default -> answer(exchange, request.path("id").toString());
            }
        }
    }

    private void answer(HttpExchange exchange, String id) throws IOException {
        if (reply == Reply.JSON) {
            send(exchange, "application/json", answerTo(id));
        } else {
            send(exchange, "text/event-stream", ": ping\n\nevent: message\ndata: " + answerTo(id) + "\n\n");
        }
    }

    private void send(HttpExchange exchange, String contentType, String body) throws IOException {
        exchange.getResponseHeaders().add("Content-Type", contentType);
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        if (gzipsUnasked) {
            exchange.getResponseHeaders().add("Content-Encoding", "gzip");
            bytes = gzipped(bytes);
        }
        exchange.sendResponseHeaders(200, bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }

    private static byte[] gzipped(byte[] plain) throws IOException {
        ByteArrayOutputStream compressed = new ByteArrayOutputStream();
        try (GZIPOutputStream gzip = new GZIPOutputStream(compressed)) {
            gzip.write(plain);
        }
        return compressed.toByteArray();
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
