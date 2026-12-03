package com.mcpscanner.checks.catalog.unadvertisedcapability;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.checks.shared.jsonrpc.McpReply;
import com.mcpscanner.mcp.capability.GatedMethod;
import com.mcpscanner.mcp.capability.UnknownMethodControl;

import java.util.Optional;

record ProbeReply(GatedMethod method, HttpRequestResponse exchange) {

    static UnknownMethodControl control(Optional<HttpRequestResponse> exchange) {
        McpReply reply = exchange.map(McpReply::of).orElse(McpReply.none());
        if (reply.error().isObject()) {
            return UnknownMethodControl.refused();
        }
        return reply.successfulResult().map(UnknownMethodControl::answered).orElseGet(UnknownMethodControl::unanswered);
    }

    static boolean reached(HttpRequestResponse exchange) {
        return exchange.response() != null && exchange.response().statusCode() > 0;
    }

    Optional<JsonNode> result() {
        return McpReply.of(exchange).successfulResult();
    }

    boolean answered() {
        return method.answeredBy(result());
    }
}
