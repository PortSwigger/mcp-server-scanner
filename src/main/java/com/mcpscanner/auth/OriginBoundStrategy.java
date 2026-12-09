package com.mcpscanner.auth;

import burp.api.montoya.http.HttpService;
import com.mcpscanner.auth.grant.RefreshGrantStore;
import com.mcpscanner.auth.oauth.SignInEvidence;
import com.mcpscanner.core.connection.CredentialProvider;
import com.mcpscanner.mcp.HttpOrigin;

import java.net.URI;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.function.Supplier;

final class OriginBoundStrategy implements AuthStrategy {

    private final AuthStrategy held;
    private final Supplier<Set<HttpOrigin>> owners;

    OriginBoundStrategy(AuthStrategy held, Supplier<Set<HttpOrigin>> owners) {
        this.held = held;
        this.owners = owners;
    }

    @Override
    public boolean heldFor(HttpService target) {
        return owners.get().contains(HttpOrigin.of(target));
    }

    @Override
    public Map<String, String> headers() {
        return held.headers();
    }

    @Override
    public void validateEndpoint(URI endpoint) {
        held.validateEndpoint(endpoint);
    }

    @Override
    public Set<String> contributedHeaderNames() {
        return held.contributedHeaderNames();
    }

    @Override
    public Optional<CredentialProvider> sharedCredentialProvider() {
        return held.sharedCredentialProvider();
    }

    @Override
    public boolean supportsRefresh() {
        return held.supportsRefresh();
    }

    @Override
    public boolean refresh() {
        return held.refresh();
    }

    @Override
    public boolean renew() {
        return held.renew();
    }

    @Override
    public Map<String, String> currentHeaders() {
        return held.currentHeaders();
    }

    @Override
    public Optional<AccessToken> currentToken() {
        return held.currentToken();
    }

    @Override
    public Optional<SignedInTokens> signedInTokens() {
        return held.signedInTokens();
    }

    @Override
    public Optional<SignInEvidence> signInEvidence() {
        return held.signInEvidence();
    }

    @Override
    public boolean isTerminallyFailed() {
        return held.isTerminallyFailed();
    }

    @Override
    public void setTerminalFailureListener(Runnable listener) {
        held.setTerminalFailureListener(listener);
    }

    @Override
    public Optional<RefreshGrantStore> refreshGrantStore() {
        return held.refreshGrantStore();
    }
}
