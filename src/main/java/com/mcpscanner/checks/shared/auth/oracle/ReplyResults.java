package com.mcpscanner.checks.shared.auth.oracle;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.checks.shared.jsonrpc.JsonRpcMessages;
import com.mcpscanner.checks.shared.jsonrpc.McpReply;

import java.util.Optional;

public final class ReplyResults {

    private final ExchangeClassifier classifier = new ExchangeClassifier();

    public Optional<JsonNode> successfulResult(HttpRequestResponse exchange) {
        ExchangeOutcome outcome = classifier.classify(exchange);
        return outcome.successful() ? outcome.result() : Optional.empty();
    }

    public Optional<JsonNode> resultReachingTool(HttpRequestResponse exchange) {
        if (exchange == null || exchange.response() == null || refused(exchange)
                || exchange.response().statusCode() / 100 != 2) {
            return Optional.empty();
        }
        McpReply reply = McpReply.answering(exchange, JsonRpcMessages::isJsonRpc2);
        return reply.error().isMissingNode() && reply.result().isObject() ? Optional.of(reply.result())
                : Optional.empty();
    }

    public boolean refused(HttpRequestResponse exchange) {
        return classifier.classify(exchange).refused();
    }
}
