package com.mcpscanner.checks.shared.session;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.mcp.ResendableRequests;

import java.time.Duration;
import java.util.Objects;
import java.util.function.Predicate;

public final class StreamingFallbacks {

    private static final Duration DEFAULT_RESPONSE_TIMEOUT = Duration.ofSeconds(30);

    private final StreamingRoutes routes = new StreamingRoutes();
    private final Predicate<HttpRequest> resendable;

    public StreamingFallbacks(Predicate<HttpRequest> resendable) {
        this.resendable = Objects.requireNonNull(resendable, "resendable must not be null");
    }

    public static StreamingFallbacks standalone() {
        ResendableRequests rule = new ResendableRequests();
        return new StreamingFallbacks(probe -> rule.resendable(probe.method(), probe.bodyToString()));
    }

    public StreamingFallback outsideBurp() {
        return outsideBurp(DEFAULT_RESPONSE_TIMEOUT);
    }

    StreamingFallback outsideBurp(Duration responseTimeout) {
        return fallback(new UnstreamingProbeClient(responseTimeout), new RawSocketProbeClient(responseTimeout));
    }

    StreamingFallback fallback(OutsideBurpClient unstreamingClient, OutsideBurpClient foreignHostClient) {
        return new StreamingFallback(routes, resendable, unstreamingClient, foreignHostClient);
    }

    public void streamsDirectly(String url) {
        routes.streamsDirectly(url);
    }

    public void forget() {
        routes.forget();
    }
}
