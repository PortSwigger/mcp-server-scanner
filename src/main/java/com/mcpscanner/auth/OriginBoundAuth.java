package com.mcpscanner.auth;

import com.mcpscanner.mcp.HttpOrigin;

import java.util.Set;
import java.util.function.Supplier;

public final class OriginBoundAuth implements Supplier<AuthStrategy> {

    private final Supplier<AuthStrategy> held;
    private final Supplier<Set<HttpOrigin>> owners;

    public OriginBoundAuth(Supplier<AuthStrategy> held, Supplier<Set<HttpOrigin>> owners) {
        this.held = held;
        this.owners = owners;
    }

    @Override
    public AuthStrategy get() {
        return new OriginBoundStrategy(held.get(), owners);
    }
}
