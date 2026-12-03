package com.mcpscanner.checks.catalog.sessionlifecycle;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.checks.shared.session.ProbeEndpoint;
import com.mcpscanner.checks.shared.session.UnissuedSessionId;
import com.mcpscanner.core.protocol.McpRequests;

import java.util.Optional;
import java.util.function.Consumer;

final class SelectedToolCaller {

    private final ProbeEndpoint endpoint;
    private final ProbeTraffic traffic;
    private final ToolCallRequests requests;
    private final String version;
    private final ChosenTool tool;
    private int calls;

    SelectedToolCaller(ProbeEndpoint endpoint, ProbeTraffic traffic, ToolCallRequests requests, String version,
                       ChosenTool tool) {
        this.endpoint = endpoint;
        this.traffic = traffic;
        this.requests = requests;
        this.version = version;
        this.tool = tool;
    }

    Optional<HttpRequestResponse> withCredentials(String sessionId) {
        return call(tool.mayWrite() ? endpoint::sendOnce : endpoint::send, sessionId);
    }

    Optional<HttpRequestResponse> withSessionOnly(String sessionId) {
        return call(withoutCredentials(), sessionId);
    }

    Optional<HttpRequestResponse> withUnissuedIdOnly() {
        return call(withoutCredentials(), UnissuedSessionId.random());
    }

    private Consumer<McpRequests.Request> withoutCredentials() {
        return tool.mayWrite() ? endpoint::sendOnceWithoutCredentials : endpoint::sendWithoutCredentials;
    }

    ChosenTool tool() {
        return tool;
    }

    int calls() {
        return calls;
    }

    private Optional<HttpRequestResponse> call(Consumer<McpRequests.Request> sender, String sessionId) {
        calls++;
        McpRequests.Request request = requests.call(version, sessionId, tool.call());
        return traffic.lastExchangeOf(() -> sender.accept(request));
    }
}
