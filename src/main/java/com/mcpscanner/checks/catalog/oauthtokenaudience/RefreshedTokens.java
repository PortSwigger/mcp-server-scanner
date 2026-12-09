package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.auth.grant.IssuedTokens;
import com.mcpscanner.checks.shared.oauth.GrantedToken;
import com.mcpscanner.checks.shared.oauth.JsonDocument;

import java.time.Duration;
import java.util.Optional;

record RefreshedTokens(Optional<GrantedToken> access, Optional<String> refreshToken, Duration lifetime) {

    private static final Duration DEFAULT_LIFETIME = Duration.ofMinutes(5);

    static Optional<RefreshedTokens> from(HttpRequestResponse exchange) {
        return JsonDocument.fromSuccessfulResponse(exchange).map(body -> new RefreshedTokens(
                body.text("access_token").map(token -> new GrantedToken(token, exchange)),
                body.text("refresh_token"), lifetime(body)));
    }

    boolean rotated(String presentedRefreshToken) {
        return refreshToken.filter(issued -> !issued.equals(presentedRefreshToken)).isPresent();
    }

    Optional<IssuedTokens> issuedKeeping(String currentRefreshToken) {
        return access.map(granted -> new IssuedTokens(granted.accessToken(),
                refreshToken.or(() -> Optional.of(currentRefreshToken)), lifetime));
    }

    private static Duration lifetime(JsonDocument body) {
        return body.wholeNumber("expires_in").filter(seconds -> seconds > 0).map(Duration::ofSeconds)
                .orElse(DEFAULT_LIFETIME);
    }

    @Override
    public String toString() {
        return "RefreshedTokens[redacted, lifetime=" + lifetime + "]";
    }
}
