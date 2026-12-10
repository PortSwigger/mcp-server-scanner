package com.mcpscanner.client;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;
import java.util.function.Consumer;

public final class StreamingRouteWatch implements ProtocolHttpTransport {

    private final ProtocolHttpTransport delegate;
    private final Consumer<URI> streamingRoutes;

    public StreamingRouteWatch(ProtocolHttpTransport delegate, Consumer<URI> streamingRoutes) {
        this.delegate = delegate;
        this.streamingRoutes = streamingRoutes;
    }

    @Override
    public ProtocolHttpResponse send(ProtocolHttpRequest request, Duration timeout)
            throws IOException, InterruptedException {
        try {
            ProtocolHttpResponse response = delegate.send(request, timeout);
            if (ProtocolBodyReader.isEventStream(response)) {
                streamingRoutes.accept(request.uri());
            }
            return response;
        } catch (BurpStreamingResponseException refused) {
            streamingRoutes.accept(request.uri());
            throw refused;
        }
    }
}
