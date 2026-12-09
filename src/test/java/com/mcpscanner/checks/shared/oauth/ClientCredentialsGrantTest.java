package com.mcpscanner.checks.shared.oauth;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.Optional;

import static com.mcpscanner.checks.shared.oauth.ScriptedHttp.json;
import static org.assertj.core.api.Assertions.assertThat;

class ClientCredentialsGrantTest {

    private static final URI TOKEN_ENDPOINT = URI.create("https://auth.example.com/oauth2/token");
    private static final ClientCredentials CLIENT = new ClientCredentials("c2",
            Optional.of(new ClientSecret("s3cret", ClientSecretMethod.BASIC)));

    private ScriptedHttp http;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
        http = new ScriptedHttp();
    }

    @Test
    void asksForAClientCredentialsTokenWithoutAResource() {
        http.on("POST", TOKEN_ENDPOINT.toString(), json(200, "{\"access_token\":\"a.b.c\",\"token_type\":\"Bearer\"}"));

        Optional<GrantedToken> granted = new ClientCredentialsGrant(http.oauth(), TOKEN_ENDPOINT).request(CLIENT);

        HttpRequest sent = http.sent().get(0);
        assertThat(sent.bodyToString()).isEqualTo("grant_type=client_credentials");
        assertThat(sent.headerValue("Authorization")).startsWith("Basic ");
        assertThat(granted).hasValueSatisfying(token -> {
            assertThat(token.accessToken()).isEqualTo("a.b.c");
            assertThat(token.exchange().request().url()).isEqualTo(TOKEN_ENDPOINT.toString());
        });
    }

    @Test
    void grantsNothingWhenTheServerRefusesOrIssuesNoAccessToken() {
        http.on("POST", TOKEN_ENDPOINT.toString(), json(400, "{\"error\":\"unauthorized_client\"}"));
        assertThat(new ClientCredentialsGrant(http.oauth(), TOKEN_ENDPOINT).request(CLIENT)).isEmpty();

        http.on("POST", TOKEN_ENDPOINT.toString(), json(200, "{\"token_type\":\"Bearer\"}"));
        assertThat(new ClientCredentialsGrant(http.oauth(), TOKEN_ENDPOINT).request(CLIENT)).isEmpty();
    }
}
