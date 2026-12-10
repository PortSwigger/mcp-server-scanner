package com.mcpscanner.client;

import com.mcpscanner.http.ReceivedExchanges;
import com.mcpscanner.http.evidence.BodyCapture;
import com.mcpscanner.http.evidence.WireRecord;
import com.mcpscanner.mcp.BoundedBodyReader;

import java.io.IOException;
import java.time.Duration;
import java.util.List;
import java.util.Objects;

public final class HandingOverTransport implements ProtocolHttpTransport {

    private final ProtocolHttpTransport delegate;
    private final ReceivedExchanges receivedExchanges;

    public HandingOverTransport(ProtocolHttpTransport delegate, ReceivedExchanges receivedExchanges) {
        this.delegate = Objects.requireNonNull(delegate);
        this.receivedExchanges = Objects.requireNonNull(receivedExchanges);
    }

    @Override
    public ProtocolHttpResponse send(ProtocolHttpRequest request, Duration timeout)
            throws IOException, InterruptedException {
        ProtocolHttpResponse response = delegate.send(request, timeout);
        return response.wire().filter(wire -> receivedExchanges.accepting())
                .map(wire -> handedOverOnClose(response, wire)).orElse(response);
    }

    private ProtocolHttpResponse handedOverOnClose(ProtocolHttpResponse response, WireRecord wire) {
        return response.withBody(new BodyCapture(response.body(), captureLimit(),
                body -> handOver(body, wire)));
    }

    private int captureLimit() {
        return (int) Math.min(BoundedBodyReader.MAX_RESPONSE_BYTES, receivedExchanges.exchangeLimit());
    }

    private void handOver(BodyCapture body, WireRecord wire) {
        if (body.truncated() && captureLimit() < BoundedBodyReader.MAX_RESPONSE_BYTES) {
            receivedExchanges.oversized();
        } else {
            receivedExchanges.received(() -> List.of(body.completing(wire).evidence()));
        }
    }
}
