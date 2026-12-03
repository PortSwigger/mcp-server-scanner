package com.mcpscanner.checks.catalog.unadvertisedcapability;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.core.connection.HttpProbeSession;
import com.mcpscanner.core.protocol.McpFlow;
import com.mcpscanner.core.protocol.McpRequests;

import java.util.Optional;
import java.util.concurrent.atomic.AtomicLong;

final class ProbeSender {

    private final HttpProbeSession session;
    private final ProbeTraffic traffic;
    private final AtomicLong ids = new AtomicLong();

    ProbeSender(HttpProbeSession session, ProbeTraffic traffic) {
        this.session = session;
        this.traffic = traffic;
    }

    Optional<HttpRequestResponse> send(String method, String params) {
        McpFlow.Session flow = session.session();
        McpRequests.Request request = McpRequests.httpPost(method, flow.version(), flow.sessionId(), params,
                ids.incrementAndGet());
        try {
            return traffic.lastExchangeOf(() -> session.send(request));
        } catch (RuntimeException unanswered) {
            return Optional.empty();
        }
    }
}
