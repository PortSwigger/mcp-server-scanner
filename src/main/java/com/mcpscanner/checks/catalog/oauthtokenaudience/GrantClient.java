package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.auth.grant.OAuthClient;
import com.mcpscanner.checks.shared.oauth.ClientCredentials;
import com.mcpscanner.checks.shared.oauth.ClientSecret;
import com.mcpscanner.checks.shared.oauth.ClientSecretMethod;

final class GrantClient {

    private GrantClient() {
    }

    static ClientCredentials credentials(OAuthClient client) {
        return new ClientCredentials(client.clientId(), client.secret()
                .filter(secret -> client.type().isConfidential())
                .map(secret -> new ClientSecret(secret, ClientSecretMethod.BASIC)));
    }
}
