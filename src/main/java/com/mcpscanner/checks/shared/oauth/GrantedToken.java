package com.mcpscanner.checks.shared.oauth;

import burp.api.montoya.http.message.HttpRequestResponse;

import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

public record GrantedToken(String accessToken, HttpRequestResponse exchange) {

    public static Optional<GrantedToken> from(HttpRequestResponse exchange) {
        return JsonDocument.fromSuccessfulResponse(exchange).flatMap(document -> document.text("access_token"))
                .map(token -> new GrantedToken(token, exchange));
    }

    public List<IssuedToken> issuedRefreshFirst() {
        Optional<IssuedToken> refresh = JsonDocument.fromSuccessfulResponse(exchange)
                .flatMap(document -> document.text("refresh_token")).map(IssuedToken::refresh);
        return Stream.concat(refresh.stream(), Stream.of(IssuedToken.access(accessToken))).toList();
    }

    @Override
    public String toString() {
        return "GrantedToken[redacted]";
    }
}
