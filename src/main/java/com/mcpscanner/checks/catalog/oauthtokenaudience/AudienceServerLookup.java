package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.checks.shared.auth.JwtClaims;
import com.mcpscanner.checks.shared.oauth.AuthorizationServer;
import com.mcpscanner.checks.shared.oauth.AuthorizationServerDiscovery;
import com.mcpscanner.checks.shared.oauth.AuthorizationServerMetadataFetcher;
import com.mcpscanner.checks.shared.oauth.HttpUris;
import com.mcpscanner.checks.shared.oauth.JsonDocument;
import com.mcpscanner.checks.shared.oauth.OAuthHttp;

import java.net.URI;
import java.util.Optional;

final class AudienceServerLookup {

    private final OAuthHttp http;

    AudienceServerLookup(OAuthHttp http) {
        this.http = http;
    }

    Step<AudienceServer> lookup(HttpRequestResponse base, HeldBearer held) {
        URI mcpEndpoint = URI.create(base.request().url());
        Optional<URI> tokenIssuer = held.claims().flatMap(JwtClaims::issuer).flatMap(HttpUris::parse);
        Optional<AuthorizationServer> advertised = tokenIssuer.isPresent() ? Optional.empty()
                : new AuthorizationServerDiscovery(http).discover(base);
        Optional<URI> issuer = tokenIssuer.or(() -> advertised.map(AuthorizationServer::issuer));
        if (issuer.isEmpty()) {
            return Step.missing("the held token names no issuer and the server advertises no authorization server");
        }
        URI resource = advertised.map(AuthorizationServer::resource).orElse(mcpEndpoint);
        return new AuthorizationServerMetadataFetcher(http).fetch(issuer.get(), Optional::of)
                .map(metadata -> server(issuer.get(), metadata, resource))
                .orElseGet(() -> Step.missing("no authorization server metadata for " + issuer.get()));
    }

    private static Step<AudienceServer> server(URI issuer, JsonDocument metadata, URI resource) {
        Optional<URI> token = metadata.webUri("token_endpoint");
        if (token.isEmpty()) {
            return Step.missing(issuer + " advertises no token endpoint");
        }
        return Step.reached(new AudienceServer(issuer, metadata.webUri("registration_endpoint"), token.get(),
                metadata.webUri("revocation_endpoint"), metadata.webUri("introspection_endpoint"), resource,
                metadata.webUri("authorization_endpoint"), metadata.texts("grant_types_supported")));
    }
}
