package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.HttpService;
import com.mcpscanner.auth.AuthStrategy;
import com.mcpscanner.checks.shared.auth.JwtClaims;

import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;

record HeldBearer(String token, Optional<JwtClaims> claims) {

    private static final String BEARER = "bearer ";

    static Optional<HeldBearer> of(AuthStrategy strategy, HttpService target) {
        return strategy.toward(target).headers().entrySet().stream()
                .filter(header -> header.getKey().equalsIgnoreCase("Authorization"))
                .map(Map.Entry::getValue)
                .filter(value -> value.toLowerCase(Locale.ROOT).startsWith(BEARER))
                .map(value -> value.substring(BEARER.length()).strip())
                .filter(token -> !token.isEmpty())
                .findFirst()
                .map(token -> new HeldBearer(token, JwtClaims.of(token)));
    }

    Optional<String> clientId() {
        return claims.flatMap(JwtClaims::clientId);
    }

    boolean sharesAudienceWith(List<String> otherAudiences) {
        List<String> heldAudiences = claims.map(JwtClaims::audiences).orElse(List.of()).stream()
                .map(AudienceName::canonical).toList();
        return otherAudiences.stream().map(AudienceName::canonical).anyMatch(heldAudiences::contains);
    }

    @Override
    public String toString() {
        return "HeldBearer[redacted, clientId=" + clientId().orElse("unknown") + "]";
    }
}
