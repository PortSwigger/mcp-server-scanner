package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.checks.shared.oauth.AuthorizationServer;

import java.net.URI;
import java.util.List;
import java.util.Optional;

record AudienceServer(URI issuer, Optional<URI> registrationEndpoint, URI tokenEndpoint,
                      Optional<URI> revocationEndpoint, Optional<URI> introspectionEndpoint, URI resource,
                      Optional<URI> authorizationEndpoint, List<String> grantTypes) {

    private static final String CLIENT_CREDENTIALS = "client_credentials";

    AudienceServer {
        grantTypes = List.copyOf(grantTypes);
    }

    boolean offersClientCredentials() {
        return grantTypes.contains(CLIENT_CREDENTIALS);
    }

    Optional<AuthorizationServer> forSignIn() {
        return authorizationEndpoint.map(authorization -> new AuthorizationServer(issuer, authorization,
                registrationEndpoint, Optional.of(tokenEndpoint), revocationEndpoint, resource,
                Optional.empty(), List.of()));
    }
}
