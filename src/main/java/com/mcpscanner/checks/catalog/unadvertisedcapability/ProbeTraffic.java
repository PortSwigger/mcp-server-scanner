package com.mcpscanner.checks.catalog.unadvertisedcapability;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.mcp.TooManyRequests;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

final class ProbeTraffic implements Consumer<HttpRequestResponse> {

    private final List<HttpRequestResponse> exchanges = new ArrayList<>();

    @Override
    public void accept(HttpRequestResponse exchange) {
        exchanges.add(exchange);
    }

    Optional<HttpRequestResponse> lastExchangeOf(Runnable send) {
        int mark = exchanges.size();
        send.run();
        return exchanges.size() > mark ? Optional.of(exchanges.get(exchanges.size() - 1)) : Optional.empty();
    }

    Optional<HttpRequestResponse> first() {
        return exchanges.stream().findFirst();
    }

    boolean throttled() {
        return exchanges.stream().anyMatch(TooManyRequests::answered);
    }
}
