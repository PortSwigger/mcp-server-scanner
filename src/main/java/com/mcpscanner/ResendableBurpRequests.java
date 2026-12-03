package com.mcpscanner;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.client.ProtocolHttpRequest;
import com.mcpscanner.mcp.ResendableRequests;

import java.util.function.Predicate;

final class ResendableBurpRequests implements Predicate<HttpRequest> {

    private volatile ResendableRequests reads;

    void bindTo(ResendableRequests reads) {
        this.reads = reads;
    }

    @Override
    public boolean test(HttpRequest request) {
        return resendable(request.method(), request.bodyToString());
    }

    boolean resendable(ProtocolHttpRequest request) {
        return resendable(request.method(), request.body());
    }

    private boolean resendable(String method, String body) {
        ResendableRequests bound = reads;
        return bound != null && bound.resendable(method, body);
    }
}
