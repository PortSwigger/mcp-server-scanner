package com.mcpscanner.checks.api;

import java.net.URI;
import java.util.List;
import java.util.Optional;

public interface SignedInConsent {

    SignedInConsent OPTED_OUT = new SignedInConsent() {
        @Override
        public boolean optedIn() {
            return false;
        }

        @Override
        public Optional<ScannerClient> scannerClient() {
            return Optional.empty();
        }

        @Override
        public boolean approvesSignInAt(URI authorizationEndpoint, URI mcpEndpoint) {
            return false;
        }

        @Override
        public Optional<SignedInSession> cookieSession(URI authorizationEndpoint, URI mcpEndpoint) {
            return Optional.empty();
        }

        @Override
        public List<BrowserConsentObservation> browserObservations(URI authorizationEndpoint) {
            return List.of();
        }
    };

    boolean optedIn();

    Optional<ScannerClient> scannerClient();

    boolean approvesSignInAt(URI authorizationEndpoint, URI mcpEndpoint);

    Optional<SignedInSession> cookieSession(URI authorizationEndpoint, URI mcpEndpoint);

    List<BrowserConsentObservation> browserObservations(URI authorizationEndpoint);
}
