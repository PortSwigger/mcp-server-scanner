package com.mcpscanner.passive;

import burp.api.montoya.http.message.HttpRequestResponse;

import java.util.LinkedHashMap;
import java.util.Map;

final class HandedOverExchanges {

    static final int DEFAULT_CAPACITY = 100_000;

    private final Map<ExchangeFingerprint, Boolean> remembered;

    HandedOverExchanges(int capacity) {
        this.remembered = new LinkedHashMap<>(16, 0.75f, true) {
            @Override
            protected boolean removeEldestEntry(Map.Entry<ExchangeFingerprint, Boolean> eldest) {
                return size() > capacity;
            }
        };
    }

    synchronized boolean firstHandOver(HttpRequestResponse exchange) {
        return ExchangeFingerprint.of(exchange)
                .map(fingerprint -> remembered.put(fingerprint, Boolean.TRUE) == null)
                .orElse(true);
    }
}
