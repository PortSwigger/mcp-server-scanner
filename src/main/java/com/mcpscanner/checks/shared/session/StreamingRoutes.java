package com.mcpscanner.checks.shared.session;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.mcp.ScannerSentinels;

import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

final class StreamingRoutes {

    private final Set<StreamingRoute> unproxied = ConcurrentHashMap.newKeySet();
    private final Set<StreamingRoute> directlyStreaming = ConcurrentHashMap.newKeySet();

    void streamed(HttpRequest probe) {
        (bypassesProxy(probe) ? directlyStreaming : unproxied).add(StreamingRoute.of(probe.url()));
    }

    void streamsDirectly(String url) {
        directlyStreaming.add(StreamingRoute.of(url));
    }

    void forget() {
        unproxied.clear();
        directlyStreaming.clear();
    }

    boolean bypassBurp(HttpRequest probe) {
        StreamingRoute route = StreamingRoute.of(probe.url());
        return unproxied.contains(route) || bypassesProxy(probe) && directlyStreaming.contains(route);
    }

    private static boolean bypassesProxy(HttpRequest probe) {
        return probe.hasHeader(ScannerSentinels.DIRECT_DELIVERY_HEADER) || probe.headers().stream()
                .noneMatch(header -> ScannerSentinels.ROUTES_TO_PROXY.contains(header.name()));
    }
}
