package com.mcpscanner.auth.oauth;

import com.mcpscanner.auth.oauth.safety.SuspiciousDestinationGate;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.testutil.MontoyaTestFactory;
import com.mcpscanner.testutil.RecordingRealHttp;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CancelledSignInTest {

    private static final String CLIENT_ID = "dcr-cancelled";
    private static final String REGISTRATION_TOKEN = "reg-token";
    private static final SuspiciousDestinationGate ALLOW_ALL =
            (url, purpose) -> SuspiciousDestinationGate.Decision.allow();

    private final List<String> deletes = new CopyOnWriteArrayList<>();
    private final McpEventLog log = new McpEventLog(null);
    private HttpServer server;
    private String issuer;

    @BeforeEach
    void startServer() throws IOException {
        MontoyaTestFactory.install();
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        issuer = "http://127.0.0.1:" + server.getAddress().getPort();
        server.createContext("/.well-known/oauth-authorization-server", exchange -> reply(exchange, 200, "{"
                + "\"issuer\":\"" + issuer + "\","
                + "\"authorization_endpoint\":\"" + issuer + "/authorize\","
                + "\"token_endpoint\":\"" + issuer + "/token\","
                + "\"registration_endpoint\":\"" + issuer + "/register\","
                + "\"response_types_supported\":[\"code\"],"
                + "\"code_challenge_methods_supported\":[\"S256\"]}"));
    }

    @AfterEach
    void stopServer() {
        Thread.interrupted();
        server.stop(0);
    }

    @Test
    void cancellingTheBrowserWaitLogsNoErrorAndDeletesTheRegisteredClient() {
        registerReturning(",\"registration_access_token\":\"" + REGISTRATION_TOKEN + "\","
                + "\"registration_client_uri\":\"" + issuer + "/register/" + CLIENT_ID + "\"");
        server.createContext("/register/" + CLIENT_ID, exchange -> {
            deletes.add(exchange.getRequestMethod() + " " + exchange.getRequestHeaders().getFirst("Authorization"));
            reply(exchange, 204, "");
        });

        cancelSignIn();

        assertThat(deletes).containsExactly("DELETE Bearer " + REGISTRATION_TOKEN);
        assertThat(levels(McpEventLog.Level.ERROR)).isEmpty();
        assertThat(levels(McpEventLog.Level.INFO)).contains(
                "Deleted the OAuth client " + CLIENT_ID + " registered for the cancelled sign-in");
    }

    @Test
    void aServerWithoutRfc7592ManagementIsNamedInTheLog() {
        registerReturning("");

        cancelSignIn();

        assertThat(levels(McpEventLog.Level.ERROR)).isEmpty();
        assertThat(levels(McpEventLog.Level.WARN)).contains("The OAuth client " + CLIENT_ID
                + " registered for the cancelled sign-in could not be deleted: the server gave no RFC 7592"
                + " registration_client_uri and registration_access_token");
    }

    @Test
    void aRefusedDeleteIsNamedInTheLog() {
        registerReturning(",\"registration_access_token\":\"" + REGISTRATION_TOKEN + "\","
                + "\"registration_client_uri\":\"" + issuer + "/register/" + CLIENT_ID + "\"");
        server.createContext("/register/" + CLIENT_ID, exchange -> reply(exchange, 405, ""));

        cancelSignIn();

        assertThat(levels(McpEventLog.Level.WARN)).contains("The OAuth client " + CLIENT_ID
                + " registered for the cancelled sign-in could not be deleted: the server answered HTTP 405");
    }

    @Test
    void aManagementUriOnAnotherOriginIsNotSentTheRegistrationToken() {
        registerReturning(",\"registration_access_token\":\"" + REGISTRATION_TOKEN + "\","
                + "\"registration_client_uri\":\"http://other.invalid/register/" + CLIENT_ID + "\"");
        RecordingRealHttp http = new RecordingRealHttp();

        cancelSignIn(http);

        assertThat(http.sentUrls).noneMatch(url -> url.contains("other.invalid"));
        assertThat(levels(McpEventLog.Level.WARN)).contains("The OAuth client " + CLIENT_ID
                + " registered for the cancelled sign-in could not be deleted: its registration_client_uri is not"
                + " on the registration endpoint's origin");
    }

    private void cancelSignIn() {
        cancelSignIn(new RecordingRealHttp());
    }

    private void cancelSignIn(RecordingRealHttp http) {
        server.start();
        OAuthAuthorizationFlow flow = new OAuthAuthorizationFlow(CallbackListenerFactory.defaultFactory(),
                uri -> Thread.currentThread().interrupt(), Clock.systemUTC(), ALLOW_ALL, log, http);
        OAuthClientHints hints = new OAuthClientHints(URI.create(issuer), List.of(), null, null, true, 0,
                Duration.ofSeconds(10));

        assertThatThrownBy(() -> flow.connect(URI.create(issuer + "/mcp"), hints))
                .isInstanceOf(OAuthException.class);
        assertThat(Thread.interrupted()).isTrue();
    }

    private void registerReturning(String management) {
        server.createContext("/register", exchange -> reply(exchange, 201, "{\"client_id\":\"" + CLIENT_ID + "\","
                + "\"redirect_uris\":[\"http://localhost:0/callback\"],\"token_endpoint_auth_method\":\"none\""
                + management + "}"));
    }

    private List<String> levels(McpEventLog.Level level) {
        return log.snapshot().stream().filter(entry -> entry.level() == level).map(McpEventLog.LogEntry::message)
                .toList();
    }

    private static void reply(HttpExchange exchange, int status, String body) throws IOException {
        byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().add("Content-Type", "application/json");
        exchange.sendResponseHeaders(status, bytes.length == 0 ? -1 : bytes.length);
        try (OutputStream out = exchange.getResponseBody()) {
            out.write(bytes);
        }
    }
}
