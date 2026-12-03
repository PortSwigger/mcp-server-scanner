package com.mcpscanner.checks.shared.auth.oracle;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.checks.shared.jsonrpc.McpReply;

import java.util.Set;

public final class PreDispatchRefusal {

    private static final Set<Integer> AUTHORIZATION_REFUSALS = Set.of(401, 403);
    private static final int CLIENT_ERRORS_END = 500;
    private static final int TOO_MANY_REQUESTS = 429;

    private PreDispatchRefusal() {
    }

    public static boolean provenBy(HttpRequestResponse exchange) {
        if (exchange == null || exchange.response() == null) {
            return false;
        }
        int status = exchange.response().statusCode();
        if (AUTHORIZATION_REFUSALS.contains(status)) {
            return true;
        }
        return status < CLIENT_ERRORS_END && status != TOO_MANY_REQUESTS && authorizationError(McpReply.of(exchange));
    }

    private static boolean authorizationError(McpReply reply) {
        JsonNode error = reply.error();
        return reply.answered() && error != null && error.isObject()
                && (RefusalText.refuses(error.path("message")) || CredentialRequirementText.statedIn(error));
    }
}
