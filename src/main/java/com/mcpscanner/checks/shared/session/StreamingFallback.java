package com.mcpscanner.checks.shared.session;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.http.OutsideBurpSends;
import com.mcpscanner.mcp.BurpStreamingRefusal;

import java.util.Optional;
import java.util.function.Predicate;
import java.util.function.Supplier;

public final class StreamingFallback {

    private static final Predicate<HttpRequest> NEVER_RESENT = probe -> false;

    private final StreamingRoutes streamingRoutes;
    private final Predicate<HttpRequest> resendable;
    private final OutsideBurpClient unstreamingClient;
    private final OutsideBurpClient foreignHostClient;

    StreamingFallback(StreamingRoutes streamingRoutes, Predicate<HttpRequest> resendable,
                      OutsideBurpClient unstreamingClient, OutsideBurpClient foreignHostClient) {
        this.streamingRoutes = streamingRoutes;
        this.resendable = resendable;
        this.unstreamingClient = unstreamingClient;
        this.foreignHostClient = foreignHostClient;
    }

    public Http around(Http http) {
        return new StreamRecoveringHttp(http, this);
    }

    public boolean sendsOutsideBurp(HttpRequest probe) {
        return streamingRoutes.bypassBurp(probe);
    }

    HttpRequestResponse send(Http http, HttpRequest probe, RequestOptions options) {
        return send(http, probe, () -> http.sendRequest(probe, options));
    }

    HttpRequestResponse send(Http http, HttpRequest probe, Supplier<HttpRequestResponse> throughBurp) {
        return send(http, probe, throughBurp, resendable);
    }

    HttpRequestResponse sendOnce(Http http, HttpRequest probe, RequestOptions options) {
        return send(http, probe, () -> http.sendRequest(probe, options), NEVER_RESENT);
    }

    private HttpRequestResponse send(Http http, HttpRequest probe, Supplier<HttpRequestResponse> throughBurp,
                                     Predicate<HttpRequest> resentAfterRefusal) {
        if (sendsOutsideBurp(probe)) {
            return refusedByBurp(http, probe);
        }
        try {
            return throughBurp.get();
        } catch (RuntimeException failure) {
            if (!BurpStreamingRefusal.refused(failure)) {
                throw failure;
            }
            streamingRoutes.streamed(probe);
            return resentAfterRefusal.test(probe) ? resent(http, probe) : withheld(http, probe);
        }
    }

    private HttpRequestResponse resent(Http http, HttpRequest probe) {
        OutsideBurpSends.reportResent(http, probe);
        return refusedByBurp(http, probe);
    }

    private static HttpRequestResponse withheld(Http http, HttpRequest probe) {
        OutsideBurpSends.reportRefusal(http);
        OutsideBurpSends.reportWithheld(http, probe);
        return HttpRequestResponse.httpRequestResponse(ScannerSentinelRemoval.from(probe), null);
    }

    private HttpRequestResponse refusedByBurp(Http http, HttpRequest probe) {
        OutsideBurpSends.reportRefusal(http);
        return outsideBurp(http, probe);
    }

    private HttpRequestResponse outsideBurp(Http http, HttpRequest probe) {
        HttpRequest stripped = ScannerSentinelRemoval.from(probe);
        Optional<HttpRequestResponse> sent = clientFor(stripped).send(stripped);
        sent.ifPresent(exchange -> OutsideBurpSends.report(http, exchange));
        return sent.orElseGet(() -> HttpRequestResponse.httpRequestResponse(stripped, null));
    }

    private OutsideBurpClient clientFor(HttpRequest probe) {
        return HostHeaderFidelity.keptOutsideBurp(probe) ? unstreamingClient : foreignHostClient;
    }
}
