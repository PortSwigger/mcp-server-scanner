package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.auth.grant.RefreshGrantStore;
import com.mcpscanner.checks.api.CheckLog;
import com.mcpscanner.checks.api.SignedInConsent;
import com.mcpscanner.checks.shared.oauth.AuthorizationServer;
import com.mcpscanner.checks.shared.oauth.OAuthHttp;
import com.mcpscanner.checks.shared.oauth.ProbeClientRegistrar;
import com.mcpscanner.checks.shared.oauth.SignedInSessionUse;
import com.mcpscanner.checks.shared.oauth.TokenRevocation;
import com.mcpscanner.logging.McpEventLog;

import java.net.URI;
import java.util.List;
import java.util.Optional;

final class ForeignTokenSources {

    private final OAuthHttp http;
    private final SignedInConsent consent;
    private final McpEventLog eventLog;
    private final CheckLog log;
    private final Optional<RefreshGrantStore> refreshGrants;

    ForeignTokenSources(OAuthHttp http, SignedInConsent consent, McpEventLog eventLog, CheckLog log,
                        Optional<RefreshGrantStore> refreshGrants) {
        this.http = http;
        this.consent = consent;
        this.eventLog = eventLog;
        this.log = log;
        this.refreshGrants = refreshGrants;
    }

    List<TokenSourceCandidate> candidates(AudienceServer server, URI mcpEndpoint) {
        return List.of(new TokenSourceCandidate("refresh for another resource", () -> refreshedGrant(server)),
                new TokenSourceCandidate("second client", () -> secondClient(server, mcpEndpoint)));
    }

    private Step<ForeignTokenSource> refreshedGrant(AudienceServer server) {
        return refreshGrants.<Step<ForeignTokenSource>>map(store -> Step.reached(
                        new OtherResourceRefresh(http, server, store, log)))
                .orElseGet(() -> Step.missing("the scanner holds no refresh token to refresh for another resource"));
    }

    private Step<ForeignTokenSource> secondClient(AudienceServer server, URI mcpEndpoint) {
        if (server.registrationEndpoint().isEmpty()) {
            return Step.missing(server.issuer() + " offers no dynamic client registration, so no second client "
                    + "can be made");
        }
        if (server.offersClientCredentials()) {
            return Step.reached(new ClientCredentialsClient(http, server, cleanupAt(server)));
        }
        String withoutClientCredentials = server.issuer() + " does not advertise the client_credentials grant and ";
        if (!consent.optedIn()) {
            return Step.notApplicable(withoutClientCredentials + SignedInSessionUse.optInOff()
                    + ", so no second client's token can be had from your signed-in session");
        }
        Optional<AuthorizationServer> signIn = server.forSignIn();
        if (signIn.isEmpty()) {
            return Step.missing(withoutClientCredentials + "advertises no authorization endpoint");
        }
        return signedIn(signIn.get(), mcpEndpoint, cleanupAt(server));
    }

    private SecondClientCleanup cleanupAt(AudienceServer server) {
        return new SecondClientCleanup(new ProbeClientRegistrar(http, server.registrationEndpoint().orElseThrow()),
                new TokenRevocation(http, server.revocationEndpoint(), server.tokenEndpoint(), eventLog), log);
    }

    private Step<ForeignTokenSource> signedIn(AuthorizationServer server, URI mcpEndpoint,
                                                SecondClientCleanup cleanup) {
        URI authorization = server.authorizationEndpoint();
        Optional<String> notApplicable = SignedInSessionUse.whyNotApplicable(server, mcpEndpoint);
        if (notApplicable.isPresent()) {
            return Step.notApplicable(notApplicable.get());
        }
        if (!consent.approvesSignInAt(authorization, mcpEndpoint)) {
            return Step.notApplicable(SignedInSessionUse.unapproved(authorization.getHost(), mcpEndpoint.getHost()));
        }
        return consent.cookieSession(authorization, mcpEndpoint)
                .<Step<ForeignTokenSource>>map(session -> Step.reached(
                        new SignedInCodeClient(http, server, session, cleanup)))
                .orElseGet(() -> Step.missing(SignedInSessionUse.noSession(authorization.getHost())));
    }
}
