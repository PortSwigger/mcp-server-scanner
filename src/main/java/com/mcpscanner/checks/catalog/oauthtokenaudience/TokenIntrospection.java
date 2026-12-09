package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.checks.shared.oauth.AuthorizationParameters;
import com.mcpscanner.checks.shared.oauth.ClientCredentials;
import com.mcpscanner.checks.shared.oauth.JsonDocument;
import com.mcpscanner.checks.shared.oauth.OAuthHttp;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;

final class TokenIntrospection {

    private final OAuthHttp http;
    private final URI endpoint;

    TokenIntrospection(OAuthHttp http, URI endpoint) {
        this.http = http;
        this.endpoint = endpoint;
    }

    Optional<IntrospectedAudience> audiences(String accessToken, ClientCredentials client) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("token", accessToken);
        form.put("token_type_hint", "access_token");
        return http.postForm(endpoint, AuthorizationParameters.encode(client.form(form)), "application/json",
                        client.headers())
                .flatMap(exchange -> JsonDocument.fromSuccessfulResponse(exchange)
                        .filter(description -> description.isTrue("active"))
                        .map(description -> new IntrospectedAudience(description.textOrTexts("aud"), exchange)));
    }
}
