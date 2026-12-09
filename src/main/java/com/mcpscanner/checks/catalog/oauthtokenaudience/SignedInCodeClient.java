package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.checks.api.SignedInSession;
import com.mcpscanner.checks.shared.oauth.AuthorizationCodeGrant;
import com.mcpscanner.checks.shared.oauth.AuthorizationServer;
import com.mcpscanner.checks.shared.oauth.ClientMetadata;
import com.mcpscanner.checks.shared.oauth.CodeGrantClient;
import com.mcpscanner.checks.shared.oauth.GrantedToken;
import com.mcpscanner.checks.shared.oauth.IssuedCode;
import com.mcpscanner.checks.shared.oauth.OAuthHttp;
import com.mcpscanner.checks.shared.oauth.ProbeCallback;
import com.mcpscanner.checks.shared.oauth.ResourceNaming;
import com.mcpscanner.checks.shared.oauth.SameOriginRedirects;
import com.mcpscanner.checks.shared.oauth.UnattendedAuthorization;
import com.mcpscanner.checks.shared.oauth.UnattendedAuthorizer;

import java.net.URI;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

final class SignedInCodeClient implements ForeignTokenSource {

    private static final String CLIENT_NAME = "MCP Scanner audience probe";

    private final OAuthHttp http;
    private final AuthorizationServer server;
    private final SignedInSession session;
    private final SecondClientCleanup cleanup;

    SignedInCodeClient(OAuthHttp http, AuthorizationServer server, SignedInSession session,
                       SecondClientCleanup cleanup) {
        this.http = http;
        this.server = server;
        this.session = session;
        this.cleanup = cleanup;
    }

    @Override
    public Step<ForeignToken> obtainToken() {
        return register().map(this::authorized)
                .orElseGet(() -> Step.missing(cleanup.registrar().endpoint()
                        + " did not register an authorization_code client"));
    }

    @Override
    public String releaseAndDescribe() {
        return cleanup.release();
    }

    private Step<ForeignToken> authorized(CodeGrantClient client) {
        UnattendedAuthorization authorization = new UnattendedAuthorizer(
                SameOriginRedirects.carryingCookies(http, UnattendedAuthorizer.MAX_REDIRECTS, session.cookies()),
                server, ResourceNaming.NO_RESOURCE).authorize(client, Optional.empty());
        return authorization.code()
                .map(code -> redeemed(client, code))
                .orElseGet(() -> Step.notApplicable(SignedInCodeRefusal.why(authorization, session.source())));
    }

    private Step<ForeignToken> redeemed(CodeGrantClient client, IssuedCode code) {
        Optional<GrantedToken> token = new AuthorizationCodeGrant(http, server.tokenEndpoint().orElseThrow())
                .redeemNamingNoResource(client, code).flatMap(GrantedToken::from);
        token.ifPresent(issued -> cleanup.granted(client.credentials(), issued));
        return token.map(issued -> Step.reached(ForeignToken.readFromJwt(client.clientId(), issued,
                        Provenance.secondClient(client.clientId(), "the authorization_code grant, authorized with "
                                + "your signed-in session's cookies from " + session.source() + " with no consent "
                                + "page"))))
                .orElseGet(() -> Step.missing(server.tokenEndpoint().orElseThrow()
                        + " issued no access token for the new client's code"));
    }

    private Optional<CodeGrantClient> register() {
        URI callback = ProbeCallback.loopback("scancheck-token-audience-" + UUID.randomUUID());
        return CodeGrantClient.register(cleanup.registrar(), ClientMetadata.codeGrant(CLIENT_NAME,
                List.of(callback.toString())), callback);
    }
}
