package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.checks.shared.oauth.ClientCredentialsGrant;
import com.mcpscanner.checks.shared.oauth.ClientMetadata;
import com.mcpscanner.checks.shared.oauth.GrantedToken;
import com.mcpscanner.checks.shared.oauth.OAuthHttp;
import com.mcpscanner.checks.shared.oauth.RegisteredClient;

import java.util.Optional;

final class ClientCredentialsClient implements ForeignTokenSource {

    private static final String GRANT = "the client_credentials grant";
    private static final ClientMetadata METADATA = ClientMetadata.clientCredentialsGrant("MCP Scanner audience probe");

    private final OAuthHttp http;
    private final AudienceServer server;
    private final SecondClientCleanup cleanup;

    ClientCredentialsClient(OAuthHttp http, AudienceServer server, SecondClientCleanup cleanup) {
        this.http = http;
        this.server = server;
        this.cleanup = cleanup;
    }

    @Override
    public Step<ForeignToken> obtainToken() {
        return cleanup.registrar().register(METADATA).client()
                .map(this::granted)
                .orElseGet(() -> Step.missing(cleanup.registrar().endpoint()
                        + " did not register a client_credentials client"));
    }

    @Override
    public String releaseAndDescribe() {
        return cleanup.release();
    }

    private Step<ForeignToken> granted(RegisteredClient client) {
        Optional<GrantedToken> token = new ClientCredentialsGrant(http, server.tokenEndpoint())
                .request(client.credentials());
        token.ifPresent(issued -> cleanup.granted(client.credentials(), issued));
        return token.map(issued -> Step.reached(ForeignToken.readFromJwt(client.clientId(), issued,
                        Provenance.secondClient(client.clientId(), GRANT))))
                .orElseGet(() -> Step.missing(server.tokenEndpoint() + " issued the new client no access token"));
    }
}
