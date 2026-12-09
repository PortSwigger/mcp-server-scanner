package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.auth.grant.IssuedTokens;
import com.mcpscanner.auth.grant.LiveRefreshGrant;
import com.mcpscanner.auth.grant.RefreshGrant;
import com.mcpscanner.auth.grant.RefreshGrantStore;
import com.mcpscanner.checks.api.CheckLog;
import com.mcpscanner.checks.shared.oauth.GrantedToken;
import com.mcpscanner.checks.shared.oauth.HttpUris;
import com.mcpscanner.checks.shared.oauth.JsonDocument;
import com.mcpscanner.checks.shared.oauth.OAuthHttp;

import java.net.URI;
import java.util.List;
import java.util.Optional;

final class OtherResourceRefresh implements ForeignTokenSource {

    private static final URI MADE_UP = MadeUpResource.IDENTIFIER;

    private final OAuthHttp http;
    private final AudienceServer server;
    private final RefreshGrantStore store;
    private final CheckLog log;
    private final RefreshRequests refreshes;

    OtherResourceRefresh(OAuthHttp http, AudienceServer server, RefreshGrantStore store, CheckLog log) {
        this.http = http;
        this.server = server;
        this.store = store;
        this.log = log;
        this.refreshes = new RefreshRequests(http, server.tokenEndpoint());
    }

    @Override
    public Step<ForeignToken> obtainToken() {
        return store.withExclusiveGrant(this::refreshedForOtherResource)
                .orElseGet(() -> Step.missing("the OAuth session holds no live refresh grant"));
    }

    @Override
    public String releaseAndDescribe() {
        return "No new client was registered; the token was left to expire, because revoking it could also "
                + "revoke your session's grant.";
    }

    private Step<ForeignToken> refreshedForOtherResource(LiveRefreshGrant live) {
        RefreshGrant grant = live.grant();
        Optional<String> elsewhere = endpointsElsewhere(grant.issuer());
        if (elsewhere.isPresent()) {
            return Step.notApplicable(elsewhere.get());
        }
        Optional<HttpRequestResponse> exchange =
                refreshes.refresh(grant, grant.refreshToken(), Optional.of(MADE_UP));
        Optional<RefreshedTokens> issued = exchange.flatMap(RefreshedTokens::from);
        issued.filter(tokens -> tokens.rotated(grant.refreshToken()))
                .ifPresent(tokens -> restoreSession(live, tokens.refreshToken().orElseThrow()));
        return issued.flatMap(RefreshedTokens::access)
                .map(access -> judged(grant, access))
                .orElseGet(() -> Step.notApplicable(refusal(exchange)));
    }

    private Optional<String> endpointsElsewhere(URI sessionIssuer) {
        boolean sameIssuer = ServerAudience.names(List.of(server.issuer().toString()), sessionIssuer);
        boolean endpointsOnIssuer = HttpUris.sameOrigin(server.tokenEndpoint(), sessionIssuer)
                && server.introspectionEndpoint().map(endpoint -> HttpUris.sameOrigin(endpoint, sessionIssuer))
                .orElse(true);
        if (sameIssuer && endpointsOnIssuer) {
            return Optional.empty();
        }
        return Optional.of("the authorization server found for this server (" + server.issuer() + ", token endpoint "
                + server.tokenEndpoint() + ") is not on the origin of the one your session signed in at ("
                + sessionIssuer + "), so your refresh token is not sent there");
    }

    private void restoreSession(LiveRefreshGrant live, String rotatedRefreshToken) {
        RefreshGrant grant = live.grant();
        Optional<HttpRequestResponse> restored = OAuthHttp.cleanup(() -> new RefreshRequests(http.forCleanup(),
                server.tokenEndpoint()).refresh(grant, rotatedRefreshToken, grant.resource()));
        Optional<IssuedTokens> tokens = restored.flatMap(RefreshedTokens::from)
                .flatMap(refreshed -> refreshed.issuedKeeping(rotatedRefreshToken));
        if (tokens.isPresent()) {
            live.adopt(tokens.get());
            return;
        }
        live.adoptRefreshToken(rotatedRefreshToken);
        log.warn("the authorization server rotated your session's refresh token when refreshing it for "
                + MADE_UP + ", and refreshing the session with the new one for this server failed ("
                + status(restored) + "); the session keeps the new refresh token and uses it when its access "
                + "token expires");
    }

    private Step<ForeignToken> judged(RefreshGrant grant, GrantedToken access) {
        ForeignToken token = ForeignToken.readFromJwt(grant.client().clientId(), access, provenance(grant));
        Optional<ForeignToken> described = token.audiences().isPresent() ? Optional.of(token)
                : introspected(grant, access).map(token::describedBy);
        if (described.isEmpty()) {
            return Step.notApplicable(unreadableAudience());
        }
        List<String> audiences = described.get().audiences().orElseThrow();
        if (!ServerAudience.names(audiences, MADE_UP)) {
            return Step.notApplicable(server.issuer() + " ignored the made-up resource " + MADE_UP
                    + " on refresh: the token's audience is " + audiences);
        }
        if (!ServerAudience.namesOnly(audiences, MADE_UP)) {
            return Step.notApplicable("the token refreshed for " + MADE_UP + " also carries the audiences "
                    + audiences + ", one of which this server may rightly accept");
        }
        return Step.reached(described.get());
    }

    private Optional<IntrospectedAudience> introspected(RefreshGrant grant, GrantedToken access) {
        return server.introspectionEndpoint().flatMap(endpoint -> new TokenIntrospection(http, endpoint)
                .audiences(access.accessToken(), GrantClient.credentials(grant.client())));
    }

    private String unreadableAudience() {
        String why = server.introspectionEndpoint()
                .map(endpoint -> "introspection at " + endpoint + " did not describe it")
                .orElse(server.issuer() + " advertises no introspection endpoint");
        return "the token refreshed for " + MADE_UP + " is opaque and " + why
                + ", so whether it was issued for that resource cannot be told";
    }

    private Provenance provenance(RefreshGrant grant) {
        return new Provenance("The scanner refreshed your own sign-in's grant (client " + grant.client().clientId()
                + ") with resource=" + MADE_UP + ", a made-up resource on another origin, and the "
                + "authorization server issued a token for that resource rather than for this server.");
    }

    private String refusal(Optional<HttpRequestResponse> exchange) {
        String error = exchange.flatMap(answered -> JsonDocument.parse(answered.response().bodyToString()))
                .flatMap(body -> body.text("error")).map(code -> " " + code).orElse("");
        return server.issuer() + " did not issue a token when your session's grant was refreshed for the made-up "
                + "resource " + MADE_UP + " (" + status(exchange) + error + ")";
    }

    private static String status(Optional<HttpRequestResponse> exchange) {
        return exchange.map(answered -> "HTTP " + answered.response().statusCode()).orElse("no answer");
    }
}
