package com.mcpscanner.checks.shared.oauth;

import com.mcpscanner.logging.Counted;
import com.mcpscanner.logging.McpEventLog;

import java.net.URI;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Collectors;

public final class TokenRevocation {

    private static final int REVOKED = 200;

    private final OAuthHttp http;
    private final Optional<URI> revocationEndpoint;
    private final URI tokenEndpoint;
    private final McpEventLog eventLog;

    public TokenRevocation(OAuthHttp http, Optional<URI> revocationEndpoint, URI tokenEndpoint,
                           McpEventLog eventLog) {
        this.http = http;
        this.revocationEndpoint = revocationEndpoint;
        this.tokenEndpoint = tokenEndpoint;
        this.eventLog = eventLog;
    }

    public List<IssuedToken> revoke(String clientId, List<IssuedToken> tokens) {
        return revoke(ClientCredentials.publicClient(clientId), tokens);
    }

    public List<IssuedToken> revoke(ClientCredentials client, List<IssuedToken> tokens) {
        if (tokens.isEmpty()) {
            return List.of();
        }
        if (revocationEndpoint.isEmpty()) {
            logLeft(client.clientId(), tokens, "the authorization server advertises no revocation endpoint");
            return tokens;
        }
        OAuthHttp cleanup = http.forCleanup();
        List<IssuedToken> unrevoked = tokens.stream()
                .filter(token -> !revoked(cleanup, revocationEndpoint.get(), client, token)).toList();
        if (!unrevoked.isEmpty()) {
            logLeft(client.clientId(), unrevoked,
                    "revocation at " + revocationEndpoint.get() + " was refused, rate-limited or unanswered");
        }
        return unrevoked;
    }

    private static boolean revoked(OAuthHttp http, URI endpoint, ClientCredentials client, IssuedToken token) {
        Map<String, String> form = new LinkedHashMap<>();
        form.put("token", token.value());
        form.put("token_type_hint", token.typeHint());
        return http.postForm(endpoint, AuthorizationParameters.encode(client.form(form)), "application/json",
                        client.headers())
                .filter(exchange -> exchange.response().statusCode() == REVOKED)
                .isPresent();
    }

    private void logLeft(String clientId, List<IssuedToken> left, String cause) {
        String types = left.stream().map(IssuedToken::typeHint).collect(Collectors.joining(", "));
        eventLog.error(Counted.of(left.size(), "OAuth token") + " (" + types + ") left live on " + HttpUris.origin(tokenEndpoint)
                + " for client_id " + clientId + " (" + cause + "); revoke them or delete the client manually");
    }
}
