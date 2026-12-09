package com.mcpscanner.client;

import com.mcpscanner.logging.McpEventLog;

import java.io.IOException;
import java.time.Duration;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

public final class StreamedReplyFallbackTransport implements ProtocolHttpTransport {

    static final String BYPASSING_BURP_WARNING = "%s: the server streams this reply (text/event-stream), which Burp"
            + " doesn't pass to extensions, so these scan requests now bypass Burp's network settings (client TLS"
            + " certificate, upstream proxy, session handling rules) and use the JDK client until disconnect. Each"
            + " read Burp refused, including any others already in flight, reached the server and was sent again,"
            + " so it ran twice; a request that may write is never sent again.";
    static final String WRITE_NOT_RESENT = "%s: Burp refused the streamed reply (text/event-stream) after the server"
            + " received the request. It may write, so it was not sent again and the caller gets Burp's refusal;"
            + " later requests on this route use the JDK client until disconnect.";

    private final ProtocolHttpTransport burpTransport;
    private final ProtocolHttpTransport jdkTransport;
    private final BooleanSupplier forwarding;
    private final Predicate<ProtocolHttpRequest> resendable;
    private final McpEventLog eventLog;
    private final Set<StreamedRoute> streamingRoutes = ConcurrentHashMap.newKeySet();

    public StreamedReplyFallbackTransport(ProtocolHttpTransport burpTransport, ProtocolHttpTransport jdkTransport,
                                          BooleanSupplier forwarding, Predicate<ProtocolHttpRequest> resendable,
                                          McpEventLog eventLog) {
        this.burpTransport = burpTransport;
        this.jdkTransport = jdkTransport;
        this.forwarding = forwarding;
        this.resendable = resendable;
        this.eventLog = eventLog;
    }

    @Override
    public ProtocolHttpResponse send(ProtocolHttpRequest request, Duration timeout)
            throws IOException, InterruptedException {
        if (!forwarding.getAsBoolean()) {
            return burpTransport.send(request, timeout);
        }
        StreamedRoute route = StreamedRoute.of(request);
        if (streamingRoutes.contains(route)) {
            return jdkTransport.send(request, timeout);
        }
        try {
            return burpTransport.send(request, timeout);
        } catch (BurpStreamingResponseException streamed) {
            if (!resendable.test(request)) {
                streamingRoutes.add(route);
                eventLog.warn(WRITE_NOT_RESENT.formatted(route));
                throw streamed;
            }
            return resentOutsideBurp(route, request, timeout);
        }
    }

    public void forgetStreamingRoutes() {
        streamingRoutes.clear();
    }

    private ProtocolHttpResponse resentOutsideBurp(StreamedRoute route, ProtocolHttpRequest request, Duration timeout)
            throws IOException, InterruptedException {
        boolean firstRefusal = streamingRoutes.add(route);
        try {
            ProtocolHttpResponse response = jdkTransport.send(request, timeout);
            if (firstRefusal) {
                eventLog.warn(BYPASSING_BURP_WARNING.formatted(route));
            }
            return response;
        } catch (IOException | InterruptedException | RuntimeException failed) {
            streamingRoutes.remove(route);
            throw failed;
        }
    }
}
