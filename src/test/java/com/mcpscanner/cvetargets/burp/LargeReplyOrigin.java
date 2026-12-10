package com.mcpscanner.cvetargets.burp;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;

final class LargeReplyOrigin implements AutoCloseable {

    private static final String PATH = "/large";

    private final HttpServer listener;
    private final ExecutorService handlers = Executors.newCachedThreadPool();
    private final byte[] body;

    private LargeReplyOrigin(HttpServer listener, int bytes) {
        this.listener = listener;
        this.body = body(bytes);
        listener.setExecutor(handlers);
        listener.createContext(PATH, this::reply);
    }

    static LargeReplyOrigin start(int bytes) {
        try {
            LargeReplyOrigin origin = new LargeReplyOrigin(
                    HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0), bytes);
            origin.listener.start();
            return origin;
        } catch (IOException bindFailure) {
            throw new UncheckedIOException(bindFailure);
        }
    }

    String url() {
        return "http://127.0.0.1:" + listener.getAddress().getPort() + PATH;
    }

    private static byte[] body(int bytes) {
        String head = "{\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"";
        String tail = "\"}]}}";
        return (head + "x".repeat(bytes - head.length() - tail.length()) + tail).getBytes(StandardCharsets.US_ASCII);
    }

    private void reply(HttpExchange exchange) {
        try (exchange) {
            exchange.getRequestBody().readAllBytes();
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
        } catch (IOException clientGone) {
            return;
        }
    }

    @Override
    public void close() {
        listener.stop(0);
        handlers.shutdownNow();
    }
}
