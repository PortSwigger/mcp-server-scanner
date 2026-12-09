package com.mcpscanner.checks.shared.oauth;

import java.net.URI;
import java.util.Optional;

public record CodeGrantClient(ClientCredentials credentials, URI callback) {

    public CodeGrantClient(String clientId, URI callback) {
        this(ClientCredentials.publicClient(clientId), callback);
    }

    public static Optional<CodeGrantClient> register(ProbeClientRegistrar registrar, ClientMetadata metadata,
                                                     URI callback) {
        return registrar.registerAddingRefreshGrantIfRequired(metadata).client()
                .map(client -> new CodeGrantClient(client.credentials(), callback));
    }

    public String clientId() {
        return credentials.clientId();
    }

    public boolean isCallback(URI location) {
        return ProbeCallback.matches(callback, location);
    }
}
