package com.mcpscanner.http;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;

import java.util.Objects;

public final class HandingOverHttp extends ForwardingHttp {

    private final ReceivedExchanges receivedExchanges;

    public HandingOverHttp(Http delegate, ReceivedExchanges receivedExchanges) {
        super(delegate);
        this.receivedExchanges = Objects.requireNonNull(receivedExchanges);
    }

    @Override
    protected HttpRequest outgoing(HttpRequest request) {
        return request;
    }

    @Override
    protected HttpRequestResponse incoming(HttpRequestResponse exchange) {
        receivedExchanges.received(exchange);
        return exchange;
    }

    @Override
    public void sentOutsideBurp(HttpRequestResponse exchange) {
        receivedExchanges.received(exchange);
        super.sentOutsideBurp(exchange);
    }
}
