package com.mcpscanner;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.http.ReceivedExchanges;

import java.util.Objects;

final class BoundReceivedExchanges implements ReceivedExchanges {

    private volatile ReceivedExchanges bound = ReceivedExchanges.NONE;

    void bindTo(ReceivedExchanges exchanges) {
        bound = Objects.requireNonNull(exchanges);
    }

    @Override
    public void received(HttpRequestResponse exchange) {
        bound.received(exchange);
    }

    @Override
    public boolean accepting() {
        return bound.accepting();
    }

    @Override
    public long exchangeLimit() {
        return bound.exchangeLimit();
    }

    @Override
    public void oversized() {
        bound.oversized();
    }

    @Override
    public void unbuilt(RuntimeException failure) {
        bound.unbuilt(failure);
    }
}
