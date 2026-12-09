package com.mcpscanner.checks.shared.oauth;

import burp.api.montoya.http.message.HttpRequestResponse;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

public final class AuthorizationCodeGrant {

    private final OAuthHttp http;
    private final URI tokenEndpoint;

    public AuthorizationCodeGrant(OAuthHttp http, URI tokenEndpoint) {
        this.http = http;
        this.tokenEndpoint = tokenEndpoint;
    }

    public static Map<String, String> form(CodeGrantClient client, IssuedCode code, Optional<URI> resource) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("grant_type", "authorization_code");
        form.put("code", code.value());
        form.put("redirect_uri", client.callback().toString());
        form.put("code_verifier", code.pkce().verifier());
        resource.ifPresent(named -> form.put("resource", named.toString()));
        return client.credentials().form(form);
    }

    public Optional<HttpRequestResponse> redeemNamingNoResource(CodeGrantClient client, IssuedCode code) {
        return http.postForm(tokenEndpoint, AuthorizationParameters.encode(form(client, code, Optional.empty())),
                "application/json", client.credentials().headers());
    }
}
