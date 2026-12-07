package com.mcpscanner.proxy;

import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.mcpscanner.testutil.ClosedPort;
import com.mcpscanner.testutil.MontoyaTestFactory;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;

import static org.assertj.core.api.Assertions.assertThat;

class LoopbackSocketTest {

    private static final String EVENTS = "event: message\r\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{}}\r\n\r\n";
    private static final byte[] REQUEST = ("POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\n"
            + "Connection: close\r\n\r\n{}").getBytes(StandardCharsets.ISO_8859_1);

    private final CountDownLatch released = new CountDownLatch(1);
    private final LoopbackSocket socket = new LoopbackSocket(Duration.ofMillis(500));
    private HttpServer server;

    @BeforeEach
    void startServer() throws IOException {
        MontoyaTestFactory.install();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/mcp", exchange -> {
            exchange.getRequestBody().readAllBytes();
            exchange.getResponseHeaders().add("Content-Type", "text/event-stream");
            byte[] body = EVENTS.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            try (OutputStream out = exchange.getResponseBody()) {
                out.write(body);
            }
        });
        server.createContext("/silent", exchange -> awaitRelease());
        server.start();
    }

    @AfterEach
    void stopServer() {
        released.countDown();
        server.stop(0);
    }

    @Test
    void returnsTheEventStreamTheLoopbackWroteWithItsContentType() {
        Optional<HttpResponse> response = socket.exchange(loopback(server.getAddress().getPort()), "POST", REQUEST);

        assertThat(response).hasValueSatisfying(reply -> {
            assertThat(reply.statusCode()).isEqualTo((short) 200);
            assertThat(reply.headerValue("Content-Type")).isEqualTo("text/event-stream");
            assertThat(reply.bodyToString()).isEqualTo(EVENTS);
        });
    }

    @Test
    void aRequestThatNeverReachedTheLoopbackGivesNoReplySoItCanBeSentAnotherWay() throws IOException {
        assertThat(socket.exchange(loopback(ClosedPort.onLoopback()), "POST", REQUEST)).isEmpty();
    }

    @Test
    void aSentRequestThatGetsNoAnswerGivesAnEmptyReplyAndIsNeverSentAgain() {
        byte[] silent = new String(REQUEST, StandardCharsets.ISO_8859_1).replace("/mcp", "/silent")
                .getBytes(StandardCharsets.ISO_8859_1);

        Optional<HttpResponse> response = socket.exchange(loopback(server.getAddress().getPort()), "POST", silent);

        assertThat(response).hasValueSatisfying(reply -> assertThat(reply.toByteArray().length()).isZero());
    }

    private static HttpService loopback(int port) {
        return HttpService.httpService("127.0.0.1", port, false);
    }

    private void awaitRelease() {
        try {
            released.await();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }
}
