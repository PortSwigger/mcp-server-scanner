package com.mcpscanner.testutil;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.http.ForwardingHttp;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

public final class OutsideBurpRecorder extends ForwardingHttp {

    private final List<HttpRequestResponse> reported = new CopyOnWriteArrayList<>();
    private final java.util.concurrent.atomic.AtomicInteger refusals = new java.util.concurrent.atomic.AtomicInteger();
    private final List<HttpRequest> resent = new CopyOnWriteArrayList<>();
    private final List<HttpRequest> withheld = new CopyOnWriteArrayList<>();

    public OutsideBurpRecorder(Http delegate) {
        super(delegate);
    }

    public List<HttpRequestResponse> reported() {
        return List.copyOf(reported);
    }

    public int refusals() {
        return refusals.get();
    }

    public List<HttpRequest> resent() {
        return List.copyOf(resent);
    }

    public List<HttpRequest> withheld() {
        return List.copyOf(withheld);
    }

    @Override
    public void withheldAfterRefusal(HttpRequest probe) {
        withheld.add(probe);
        super.withheldAfterRefusal(probe);
    }

    @Override
    public void resentAfterRefusal(HttpRequest probe) {
        resent.add(probe);
        super.resentAfterRefusal(probe);
    }

    @Override
    public void streamRefused() {
        refusals.incrementAndGet();
        super.streamRefused();
    }

    @Override
    protected HttpRequest outgoing(HttpRequest request) {
        return request;
    }

    @Override
    public void sentOutsideBurp(HttpRequestResponse exchange) {
        reported.add(exchange);
        super.sentOutsideBurp(exchange);
    }
}
