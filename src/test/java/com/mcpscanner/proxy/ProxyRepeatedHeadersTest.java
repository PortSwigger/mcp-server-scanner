package com.mcpscanner.proxy;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.auth.BearerTokenAuthStrategy;
import com.mcpscanner.client.McpScannerSession;
import com.mcpscanner.client.McpServerConfig;
import com.mcpscanner.client.TransportType;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.testutil.MontoyaTestFactory;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.http.HttpClient;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.function.Function;

import static org.assertj.core.api.Assertions.assertThat;

class ProxyRepeatedHeadersTest {

    private static final List<String> COOKIES = List.of("first=1; Path=/", "second=2; HttpOnly");
    private static final List<String> REPEATED = List.of("one", "two");
    private static final String TOOL_CALL =
            "{\"jsonrpc\":\"2.0\",\"id\":9,\"method\":\"tools/call\",\"params\":{\"name\":\"echo\",\"arguments\":{}}}";

    enum Route {
        MANAGED_SESSION(proxy -> proxy.auditHeaders(Map.of())),
        ISOLATED_IDENTITY(proxy -> Map.of("Authorization", "Bearer B")),
        PRESENTED_SESSION(proxy -> Map.of("Authorization", "Bearer B", "Mcp-Session-Id", "presented-session"));

        private final Function<SseProxyServer, Map<String, String>> headers;

        Route(Function<SseProxyServer, Map<String, String>> headers) {
            this.headers = headers;
        }
    }

    @BeforeEach
    void installMontoya() {
        MontoyaTestFactory.install();
    }

    @ParameterizedTest
    @EnumSource(Route.class)
    void repeatedUpstreamHeadersReachBurpAsSeparateLinesInOrder(Route route) throws Exception {
        try (RepeatingServer server = new RepeatingServer()) {
            HttpClient http = HttpClient.newHttpClient();
            McpScannerSession session = new McpScannerSession(http, new McpEventLog(null));
            session.connect(new McpServerConfig(server.endpoint(), TransportType.STREAMABLE_HTTP,
                    new BearerTokenAuthStrategy("A")));
            SseProxyServer proxy = TestSseProxies.builder(session).httpClient(http).build();
            proxy.start();
            try {
                List<String> headerLines = postThroughProxy(proxy.port(), route.headers.apply(proxy));

                assertThat(headerLines.get(0)).startsWith("HTTP/1.1 200");
                assertThat(valuesOf(headerLines, "Set-Cookie")).containsExactlyElementsOf(COOKIES);
                assertThat(valuesOf(headerLines, "X-Repeated")).containsExactlyElementsOf(REPEATED);
            } finally {
                proxy.stop();
                session.disconnect();
            }
        }
    }

    private static List<String> postThroughProxy(int port, Map<String, String> headers) throws IOException {
        try (Socket socket = new Socket("127.0.0.1", port)) {
            socket.setSoTimeout(10_000);
            byte[] body = TOOL_CALL.getBytes(StandardCharsets.UTF_8);
            StringBuilder request = new StringBuilder("POST /mcp HTTP/1.1\r\n")
                    .append("Host: 127.0.0.1:").append(port).append("\r\n")
                    .append("Content-Type: application/json\r\n")
                    .append("Accept: application/json, text/event-stream\r\n")
                    .append("Content-Length: ").append(body.length).append("\r\n")
                    .append("Connection: close\r\n");
            headers.forEach((name, value) -> request.append(name).append(": ").append(value).append("\r\n"));
            OutputStream out = socket.getOutputStream();
            out.write(request.append("\r\n").toString().getBytes(StandardCharsets.ISO_8859_1));
            out.write(body);
            out.flush();
            return Arrays.asList(readHead(socket.getInputStream()).split("\r\n"));
        }
    }

    private static String readHead(InputStream in) throws IOException {
        ByteArrayOutputStream head = new ByteArrayOutputStream();
        int next;
        while ((next = in.read()) != -1) {
            head.write(next);
            if (head.toString(StandardCharsets.ISO_8859_1).endsWith("\r\n\r\n")) break;
        }
        return head.toString(StandardCharsets.ISO_8859_1).strip();
    }

    private static List<String> valuesOf(List<String> headerLines, String name) {
        String prefix = name.toLowerCase(Locale.ROOT) + ":";
        return headerLines.stream()
                .filter(line -> line.toLowerCase(Locale.ROOT).startsWith(prefix))
                .map(line -> line.substring(prefix.length()).strip())
                .toList();
    }

    private static final class RepeatingServer implements AutoCloseable {
        private final HttpServer server;

        private RepeatingServer() throws IOException {
            server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
            server.createContext("/mcp", this::serve);
            server.start();
        }

        private String endpoint() {
            return "http://127.0.0.1:" + server.getAddress().getPort() + "/mcp";
        }

        private void serve(HttpExchange exchange) throws IOException {
            try (exchange) {
                if (exchange.getRequestMethod().equals("DELETE")) {
                    reply(exchange, "", 204);
                    return;
                }
                JsonNode request = McpObjectMapper.INSTANCE.readTree(exchange.getRequestBody());
                switch (request.path("method").asText()) {
                    case "notifications/initialized" -> reply(exchange, "", 202);
                    case "initialize" -> {
                        exchange.getResponseHeaders().add("Mcp-Session-Id", "fixture-session");
                        reply(exchange, result(request, "{\"protocolVersion\":\"2025-03-26\",\"capabilities\":{},"
                                + "\"serverInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}"), 200);
                    }
                    default -> {
                        COOKIES.forEach(cookie -> exchange.getResponseHeaders().add("Set-Cookie", cookie));
                        REPEATED.forEach(value -> exchange.getResponseHeaders().add("X-Repeated", value));
                        reply(exchange, result(request, "{\"content\":[]}"), 200);
                    }
                }
            }
        }

        private static String result(JsonNode request, String result) {
            return "{\"jsonrpc\":\"2.0\",\"id\":" + request.path("id") + ",\"result\":" + result + "}";
        }

        private static void reply(HttpExchange exchange, String body, int status) throws IOException {
            exchange.getResponseHeaders().add("Content-Type", "application/json");
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
            exchange.getResponseBody().write(bytes);
        }

        @Override
        public void close() {
            server.stop(0);
        }
    }
}
