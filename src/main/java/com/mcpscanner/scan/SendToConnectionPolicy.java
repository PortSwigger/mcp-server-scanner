package com.mcpscanner.scan;

import com.mcpscanner.mcp.ScannerSentinels;

import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;

public final class SendToConnectionPolicy implements Supplier<ScanConnection> {

    private final BooleanSupplier handleAuthentication;
    private final BooleanSupplier legacySse;
    private final Supplier<ScanConnection> managedConnection;
    private final Supplier<Map<String, String>> currentCredentials;

    public SendToConnectionPolicy(BooleanSupplier handleAuthentication, BooleanSupplier legacySse,
                                  Supplier<ScanConnection> managedConnection,
                                  Supplier<Map<String, String>> currentCredentials) {
        this.handleAuthentication = Objects.requireNonNull(handleAuthentication);
        this.legacySse = Objects.requireNonNull(legacySse);
        this.managedConnection = Objects.requireNonNull(managedConnection);
        this.currentCredentials = Objects.requireNonNull(currentCredentials);
    }

    public boolean handlesAuthentication() {
        return handleAuthentication.getAsBoolean();
    }

    public boolean legacySse() {
        return legacySse.getAsBoolean();
    }

    @Override
    public ScanConnection get() {
        ScanConnection managed = managedConnection.get();
        return handlesAuthentication()
                ? managed
                : managed.withHeaders(baseline -> plainHandoffHeaders());
    }

    private Map<String, String> plainHandoffHeaders() {
        Map<String, String> credentials = currentCredentials.get();
        if (!legacySse()) {
            return credentials;
        }
        Map<String, String> routed = new LinkedHashMap<>(credentials);
        routed.put(ScannerSentinels.VIA_PROXY_HEADER, ScannerSentinels.SENTINEL_VALUE);
        return routed;
    }
}
