package com.mcpscanner;

import burp.api.montoya.http.Http;
import com.mcpscanner.client.BurpProtocolHttpTransport;
import com.mcpscanner.client.HandingOverTransport;
import com.mcpscanner.client.JdkProtocolHttpTransport;
import com.mcpscanner.client.McpHttpClients;
import com.mcpscanner.client.ProtocolHttpRequest;
import com.mcpscanner.client.ProtocolHttpTransport;
import com.mcpscanner.client.SelectableProtocolTransport;
import com.mcpscanner.client.StreamedReplyFallbackTransport;
import com.mcpscanner.http.ReceivedExchanges;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.proxy.ContentDecodingTransport;
import com.mcpscanner.proxy.SentinelStrippingTransport;
import com.mcpscanner.proxy.UpstreamCaptures;

import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

final class SharedUpstreamTransport {

    private final BurpProtocolHttpTransport burpTransport;
    private final StreamedReplyFallbackTransport burpUnlessStreamed;
    private final ProtocolHttpTransport sentinelFreeTransport;

    private SharedUpstreamTransport(BurpProtocolHttpTransport burpTransport, BooleanSupplier useBurpNetworking,
                                    Predicate<ProtocolHttpRequest> resendable, McpEventLog eventLog,
                                    UpstreamCaptures captures, ReceivedExchanges receivedExchanges) {
        ProtocolHttpTransport jdkTransport = new HandingOverTransport(
                new JdkProtocolHttpTransport(McpHttpClients.upstream()), receivedExchanges);
        this.burpTransport = burpTransport;
        this.burpUnlessStreamed = new StreamedReplyFallbackTransport(burpTransport, jdkTransport,
                captures::forwarding, resendable, eventLog);
        this.sentinelFreeTransport = new SentinelStrippingTransport(new ContentDecodingTransport(captures.recording(
                new SelectableProtocolTransport(useBurpNetworking, burpUnlessStreamed, jdkTransport, eventLog))));
    }

    static SharedUpstreamTransport over(Http http, BooleanSupplier useBurpNetworking,
                                        Predicate<ProtocolHttpRequest> resendable, McpEventLog eventLog,
                                        UpstreamCaptures captures, ReceivedExchanges receivedExchanges) {
        return new SharedUpstreamTransport(new BurpProtocolHttpTransport(http), useBurpNetworking, resendable,
                eventLog, captures, receivedExchanges);
    }

    ProtocolHttpTransport transport() {
        return sentinelFreeTransport;
    }

    void forgetStreamingRoutes() {
        burpUnlessStreamed.forgetStreamingRoutes();
    }

    void close() {
        burpTransport.close();
    }
}
