package com.mcpscanner.client;

import com.mcpscanner.auth.NoAuthStrategy;
import com.mcpscanner.config.ClientIdentityProvider;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.testutil.MontoyaTestFactory;
import com.mcpscanner.testutil.TestPki;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;

import java.io.IOException;
import java.net.http.HttpClient;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@Timeout(60)
class UntrustedServerCertificateConnectTest {

    @TempDir
    static Path pkiDirectory;
    private static TestPki pki;

    private final McpEventLog eventLog = new McpEventLog(null);
    private McpFixtureServer server;

    @BeforeAll
    static void generatePki() throws IOException, GeneralSecurityException {
        pki = TestPki.generate(pkiDirectory);
    }

    @BeforeEach
    void startServer() throws IOException, GeneralSecurityException {
        MontoyaTestFactory.install();
        server = McpFixtureServer.overHttps(McpFixtureProfile.streamable("2025-06-18"),
                pki.serverWithoutClientAuthentication());
    }

    @AfterEach
    void shutDown() {
        server.close();
        eventLog.shutdown();
    }

    @ParameterizedTest
    @EnumSource(value = TransportType.class, names = {"AUTO", "STREAMABLE_HTTP", "SSE"})
    void aServerCertificateJavaDoesNotTrustIsReportedAsUntrustedWithTheBurpSetting(TransportType transport) {
        HttpClient defaultTrust = HttpClient.newHttpClient();
        McpScannerSession session = new McpScannerSession(defaultTrust, new JdkProtocolHttpTransport(defaultTrust),
                eventLog, () -> true, ClientIdentityProvider.defaults());
        session.setUseBurpNetworking(() -> false);

        assertThatThrownBy(() -> session.connect(new McpServerConfig(server.endpoint(), transport,
                new NoAuthStrategy()))).isInstanceOf(IllegalStateException.class);

        assertThat(errors()).containsExactly("The server's TLS certificate is not trusted (for example, it is"
                + " self-signed): requests that do not go through Burp only accept certificates Java trusts. Turn on"
                + " \"Send requests through Burp\" and connect with Streamable HTTP or modern HTTP, so Burp accepts"
                + " the server's certificate.");
        assertThat(eventLog.snapshot()).extracting(McpEventLog.LogEntry::level)
                .doesNotContain(McpEventLog.Level.WARN);
    }

    private List<String> errors() {
        return eventLog.snapshot().stream().filter(entry -> entry.level() == McpEventLog.Level.ERROR)
                .map(McpEventLog.LogEntry::message).toList();
    }
}
