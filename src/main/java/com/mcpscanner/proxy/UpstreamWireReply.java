package com.mcpscanner.proxy;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import com.mcpscanner.http.evidence.WireRecord;

import java.util.Objects;
import java.util.Optional;

final class UpstreamWireReply {

    private UpstreamWireReply() {
    }

    static Optional<HttpResponse> of(ForwardCapture capture, String forwardedBody) {
        return capture.chosenFor(forwardedBody)
                .filter(exchange -> exchange.wires().size() == 1)
                .map(exchange -> exchange.wires().get(0))
                .map(WireRecord::evidence)
                .map(HttpRequestResponse::response)
                .filter(Objects::nonNull);
    }
}
