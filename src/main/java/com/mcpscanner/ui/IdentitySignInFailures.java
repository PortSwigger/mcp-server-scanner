package com.mcpscanner.ui;

import com.mcpscanner.identity.Identity;
import com.mcpscanner.identity.IdentityRegistry;
import com.mcpscanner.identity.credentials.SignInQueue;
import com.mcpscanner.identity.credentials.SignInStatus;
import com.mcpscanner.identity.discovery.DiscoveryOutcome;
import com.mcpscanner.identity.discovery.IdentityListings;
import com.mcpscanner.ui.access.SignInFailure;
import com.mcpscanner.ui.access.SignInFailures;

import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.Consumer;

final class IdentitySignInFailures implements SignInFailures {

    private final IdentityRegistry registry;
    private final SignInQueue signIns;
    private final IdentityListings listings;
    private final Map<Runnable, Consumer<String>> signInListeners = new ConcurrentHashMap<>();

    IdentitySignInFailures(IdentityRegistry registry, SignInQueue signIns, IdentityListings listings) {
        this.registry = registry;
        this.signIns = signIns;
        this.listings = listings;
    }

    @Override
    public List<SignInFailure> current() {
        return registry.otherUsers().stream().filter(Identity::compared).flatMap(identity -> failure(identity).stream()).toList();
    }

    @Override
    public void addListener(Runnable listener) {
        Consumer<String> signInListener = identityId -> listener.run();
        signInListeners.put(listener, signInListener);
        signIns.addListener(signInListener);
        listings.addListener(listener);
    }

    @Override
    public void removeListener(Runnable listener) {
        Optional.ofNullable(signInListeners.remove(listener)).ifPresent(signIns::removeListener);
        listings.removeListener(listener);
    }

    private Optional<SignInFailure> failure(Identity identity) {
        return reason(identity.id()).map(reason -> new SignInFailure(identity.id(), identity.name(), reason));
    }

    private Optional<String> reason(String identityId) {
        SignInStatus status = signIns.status(identityId);
        if (status.state() == SignInStatus.State.FAILED) {
            return Optional.of(status.reason().orElse("sign-in failed"));
        }
        return listings.outcome(identityId).filter(DiscoveryOutcome.Failed.class::isInstance)
                .map(outcome -> ((DiscoveryOutcome.Failed) outcome).reason());
    }
}
