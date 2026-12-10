package com.mcpscanner.checks.registry;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.http.EmptyResponse;
import com.mcpscanner.http.ForwardingHttp;
import com.mcpscanner.mcp.ScannerSentinels;

import java.util.concurrent.atomic.AtomicBoolean;

final class UnansweredProbes extends ForwardingHttp {

    private final AtomicBoolean any = new AtomicBoolean();

    UnansweredProbes(Http delegate) {
        super(delegate);
    }

    boolean any() {
        return any.get();
    }

    @Override
    protected HttpRequest outgoing(HttpRequest request) {
        return request;
    }

    @Override
    protected HttpRequestResponse incoming(HttpRequestResponse exchange) {
        if (unanswered(exchange)) {
            any.set(true);
        }
        return exchange;
    }

    static boolean markedUnanswered(HttpRequestResponse exchange) {
        return exchange != null && exchange.response() != null
                && exchange.response().hasHeader(ScannerSentinels.NO_UPSTREAM_REPLY_HEADER);
    }

    private static boolean unanswered(HttpRequestResponse exchange) {
        return exchange == null || exchange.response() == null || EmptyResponse.is(exchange.response())
                || markedUnanswered(exchange);
    }
}
