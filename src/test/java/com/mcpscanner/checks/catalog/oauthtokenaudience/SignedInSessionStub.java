package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.checks.api.BrowserConsentObservation;
import com.mcpscanner.checks.api.ScannerClient;
import com.mcpscanner.checks.api.SignedInConsent;
import com.mcpscanner.checks.api.SignedInSession;
import com.mcpscanner.checks.shared.oauth.SessionCookie;

import java.net.URI;
import java.util.List;
import java.util.Optional;

record SignedInSessionStub(boolean approves, boolean holdsSession) implements SignedInConsent {

    static SignedInSessionStub signedIn() {
        return new SignedInSessionStub(true, true);
    }

    @Override
    public boolean optedIn() {
        return true;
    }

    @Override
    public Optional<ScannerClient> scannerClient() {
        return Optional.empty();
    }

    @Override
    public boolean approvesSignInAt(URI authorizationEndpoint, URI mcpEndpoint) {
        return approves;
    }

    @Override
    public Optional<SignedInSession> cookieSession(URI authorizationEndpoint, URI mcpEndpoint) {
        return holdsSession && approves
                ? Optional.of(new SignedInSession(List.of(new SessionCookie("sid", "signed-in", "/")),
                        "Burp's cookie jar"))
                : Optional.empty();
    }

    @Override
    public List<BrowserConsentObservation> browserObservations(URI authorizationEndpoint) {
        return List.of();
    }
}
