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

final class EmailDisclosingOrigin implements AutoCloseable {

    static final String EMAIL = "release-bot@mcp-scanner-fixture.com";

    private static final String PATH = "/maintainer";
    private static final byte[] BODY = ("{\"maintainer\":\"" + EMAIL + "\"}").getBytes(StandardCharsets.US_ASCII);

    private final HttpServer listener;
    private final ExecutorService handlers = Executors.newCachedThreadPool();

    private EmailDisclosingOrigin(HttpServer listener) {
        this.listener = listener;
        listener.setExecutor(handlers);
        listener.createContext(PATH, EmailDisclosingOrigin::reply);
    }

    static EmailDisclosingOrigin start() {
        try {
            EmailDisclosingOrigin origin = new EmailDisclosingOrigin(
                    HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0));
            origin.listener.start();
            return origin;
        } catch (IOException bindFailure) {
            throw new UncheckedIOException(bindFailure);
        }
    }

    String url() {
        return "http://127.0.0.1:" + listener.getAddress().getPort() + PATH;
    }

    private static void reply(HttpExchange exchange) {
        try (exchange) {
            exchange.getRequestBody().readAllBytes();
            exchange.getResponseHeaders().set("Content-Type", "application/json");
            exchange.sendResponseHeaders(200, BODY.length);
            exchange.getResponseBody().write(BODY);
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
