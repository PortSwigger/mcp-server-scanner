package com.mcpscanner.http;

import burp.api.montoya.http.message.HttpRequestResponse;

import java.util.List;
import java.util.function.Supplier;

@FunctionalInterface
public interface ReceivedExchanges {

    ReceivedExchanges NONE = new ReceivedExchanges() {
        @Override
        public void received(HttpRequestResponse exchange) {
        }

        @Override
        public boolean accepting() {
            return false;
        }
    };

    void received(HttpRequestResponse exchange);

    default boolean accepting() {
        return true;
    }

    default long exchangeLimit() {
        return Long.MAX_VALUE;
    }

    default void oversized() {
    }

    default void unbuilt(RuntimeException failure) {
    }

    default void received(Supplier<? extends List<HttpRequestResponse>> evidence) {
        if (!accepting()) {
            return;
        }
        try {
            evidence.get().forEach(this::received);
        } catch (RuntimeException unbuildable) {
            unbuilt(unbuildable);
        }
    }
}
