package com.mcpscanner.checks.shared.oauth;

import java.net.URI;
import java.util.Map;
import java.util.Optional;

public final class ClientCredentialsGrant {

    private static final Map<String, String> GRANT = Map.of("grant_type", "client_credentials");

    private final OAuthHttp http;
    private final URI tokenEndpoint;

    public ClientCredentialsGrant(OAuthHttp http, URI tokenEndpoint) {
        this.http = http;
        this.tokenEndpoint = tokenEndpoint;
    }

    public Optional<GrantedToken> request(ClientCredentials client) {
        return http.postForm(tokenEndpoint, AuthorizationParameters.encode(client.form(GRANT)), "application/json",
                        client.headers())
                .flatMap(GrantedToken::from);
    }
}
