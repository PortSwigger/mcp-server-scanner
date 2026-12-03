package com.mcpscanner.config;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.TreeSet;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Collectors;

public final class SignInServerApprovals {

    private static final String SEPARATOR = " ";

    private final ExtensionConfigStore configStore;
    private final List<Runnable> listeners = new CopyOnWriteArrayList<>();
    private volatile String awaitingApproval;

    public SignInServerApprovals(ExtensionConfigStore configStore) {
        this.configStore = Objects.requireNonNull(configStore, "configStore must not be null");
    }

    public Set<String> approved() {
        String saved = Objects.requireNonNullElse(configStore.signedInConsentApprovedHosts(), "");
        return Arrays.stream(saved.split(SEPARATOR)).filter(host -> !host.isEmpty())
                .collect(Collectors.toCollection(TreeSet::new));
    }

    public boolean approves(String host) {
        return normalised(host).filter(approved()::contains).isPresent();
    }

    public synchronized void approve(String host) {
        normalised(host).ifPresent(approved -> {
            Set<String> hosts = approved();
            hosts.add(approved);
            configStore.setSignedInConsentApprovedHosts(String.join(SEPARATOR, hosts));
            if (approved.equals(awaitingApproval)) {
                awaitingApproval = null;
            }
            changed();
        });
    }

    public void refused(String host) {
        normalised(host).ifPresent(refused -> {
            awaitingApproval = refused;
            changed();
        });
    }

    public Optional<String> awaitingApproval() {
        return Optional.ofNullable(awaitingApproval);
    }

    public void addListener(Runnable listener) {
        listeners.add(Objects.requireNonNull(listener, "listener must not be null"));
    }

    public void removeListener(Runnable listener) {
        listeners.remove(listener);
    }

    private void changed() {
        listeners.forEach(Runnable::run);
    }

    private static Optional<String> normalised(String host) {
        return Optional.ofNullable(host).map(String::strip).filter(name -> !name.isEmpty() && !name.contains(SEPARATOR))
                .map(name -> name.toLowerCase(Locale.ROOT));
    }
}
