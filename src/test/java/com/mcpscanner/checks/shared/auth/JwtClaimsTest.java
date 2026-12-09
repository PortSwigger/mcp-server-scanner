package com.mcpscanner.checks.shared.auth;

import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.util.Base64;

import static org.assertj.core.api.Assertions.assertThat;

class JwtClaimsTest {

    static String jwt(String claims) {
        Base64.Encoder encoder = Base64.getUrlEncoder().withoutPadding();
        return encoder.encodeToString("{\"alg\":\"RS256\"}".getBytes(StandardCharsets.UTF_8)) + "."
                + encoder.encodeToString(claims.getBytes(StandardCharsets.UTF_8)) + ".c2lnbmF0dXJl";
    }

    @Test
    void readsIssuerAudiencesAndClientFromTheUnverifiedPayload() {
        JwtClaims claims = JwtClaims.of(jwt("{\"iss\":\"https://idp.example/\",\"aud\":[\"https://mcp.example/mcp\"],"
                + "\"client_id\":\"app-a\"}")).orElseThrow();

        assertThat(claims.issuer()).contains("https://idp.example/");
        assertThat(claims.audiences()).containsExactly("https://mcp.example/mcp");
        assertThat(claims.clientId()).contains("app-a");
    }

    @Test
    void readsASingleAudienceStringAndFallsBackToAzpForTheClient() {
        JwtClaims claims = JwtClaims.of(jwt("{\"aud\":\"api\",\"azp\":\"app-b\"}")).orElseThrow();

        assertThat(claims.audiences()).containsExactly("api");
        assertThat(claims.clientId()).contains("app-b");
        assertThat(claims.issuer()).isEmpty();
    }

    @Test
    void readsNothingFromAnOpaqueToken() {
        assertThat(JwtClaims.of("opaque-access-token")).isEmpty();
        assertThat(JwtClaims.of("a.%%%.c")).isEmpty();
    }
}
