package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.auth.grant.RefreshGrant;
import com.mcpscanner.checks.shared.oauth.AuthorizationParameters;
import com.mcpscanner.checks.shared.oauth.ClientCredentials;
import com.mcpscanner.checks.shared.oauth.OAuthHttp;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

final class RefreshRequests {

    private final OAuthHttp http;
    private final URI tokenEndpoint;

    RefreshRequests(OAuthHttp http, URI tokenEndpoint) {
        this.http = http;
        this.tokenEndpoint = tokenEndpoint;
    }

    Optional<HttpRequestResponse> refresh(RefreshGrant grant, String refreshToken, Optional<URI> resource) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "refresh_token");
        form.put("refresh_token", refreshToken);
        resource.ifPresent(named -> form.put("resource", named.toString()));
        if (!grant.requestedScopes().isEmpty()) {
            form.put("scope", String.join(" ", grant.requestedScopes()));
        }
        ClientCredentials client = GrantClient.credentials(grant.client());
        return http.postForm(tokenEndpoint, AuthorizationParameters.encode(client.form(form)), "application/json",
                client.headers());
    }
}
