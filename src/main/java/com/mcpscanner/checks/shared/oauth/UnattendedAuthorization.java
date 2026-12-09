package com.mcpscanner.checks.shared.oauth;

import burp.api.montoya.http.message.HttpRequestResponse;

import java.net.URI;
import java.util.List;
import java.util.Optional;

public record UnattendedAuthorization(Optional<IssuedCode> code, List<HttpRequestResponse> exchanges,
                               Optional<URI> sessionCreatedBy, boolean hopLimitReached, Optional<URI> callback) {

    public UnattendedAuthorization {
        exchanges = List.copyOf(exchanges);
    }

    public static UnattendedAuthorization unanswered() {
        return new UnattendedAuthorization(Optional.empty(), List.of(), Optional.empty(), false,
                Optional.empty());
    }

    public int redirectsFollowed() {
        return Math.max(0, exchanges.size() - 1);
    }
}
