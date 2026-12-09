package com.mcpscanner.checks.catalog.oauthauthorizationconsent;

import com.mcpscanner.checks.api.SkipReason;
import com.mcpscanner.checks.shared.oauth.SignedInSessionUse;

import java.net.URI;

final class SignedInSkips {

    static final SkipReason OPT_IN_OFF = SkipReason.notApplicable(SignedInSessionUse.optInOff());
    static final SkipReason SCANNER_CLIENT_UNKNOWN = SkipReason.prerequisiteMissing(
            "the scanner's own OAuth client is unknown: connect with OAuth");
    static final SkipReason NO_CLIENT_ISSUED =
            SkipReason.prerequisiteMissing("dynamic client registration did not issue a client_id");
    static final SkipReason SUBSUMED = SkipReason.notApplicable("subsumed: the authorization server already issued "
            + "a code without consent to a freshly named client on an unrelated host");

    private SignedInSkips() {
    }

    static SkipReason inconclusiveControl(String why) {
        return SkipReason.notApplicable("the fresh-client control was inconclusive: " + why);
    }

    static SkipReason foreignIssuer(URI scannerIssuer, URI probedIssuer) {
        return SkipReason.prerequisiteMissing("the scanner's own OAuth client was issued by " + scannerIssuer
                + ", not by " + probedIssuer + ", the authorization server under test");
    }

    static SkipReason unapprovedServer(String authorizationHost, String mcpHost) {
        return SkipReason.notApplicable(SignedInSessionUse.unapproved(authorizationHost, mcpHost));
    }

    static SkipReason noSession(String authorizationHost) {
        return SkipReason.prerequisiteMissing(SignedInSessionUse.noSession(authorizationHost));
    }
}
