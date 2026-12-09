package com.mcpscanner.checks.catalog.unadvertisedcapability;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.checks.shared.jsonrpc.JsonRpcEnvelope;
import com.mcpscanner.checks.shared.jsonrpc.McpReply;
import com.mcpscanner.mcp.McpMethods;
import com.mcpscanner.mcp.capability.AdvertisedCapabilities;

import java.util.Optional;

record InitializeReply(HttpRequestResponse exchange, AdvertisedCapabilities advertised) {

    static Optional<InitializeReply> in(ProbeTraffic traffic) {
        return traffic.first()
                .filter(exchange -> JsonRpcEnvelope.of(exchange.request()).method()
                        .filter(McpMethods.INITIALIZE::equals).isPresent())
                .flatMap(exchange -> McpReply.of(exchange).successfulResult()
                        .filter(result -> result.path("capabilities").isObject())
                        .map(result -> new InitializeReply(exchange, new AdvertisedCapabilities(
                                result.path("capabilities"), result.path("protocolVersion").asText(null)))));
    }
}
