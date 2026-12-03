package com.mcpscanner.checks.shared.auth.oracle;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.checks.shared.jsonrpc.JsonNodes;
import com.mcpscanner.checks.shared.jsonrpc.JsonRpcMessages;

import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

final class RefusalText {

    private static final int MAX_DEPTH = 8;
    private static final int MAX_TEXT_LENGTH = 16_384;
    private static final String LEAD =
            "\\s*+(?:error\\s*+:\\s*+)?(?:http\\s*+)?(?:(?:401|403)\\s*+[:\\[-]?\\s*+)?";
    private static final String PHRASE = "(?:unauthorized|forbidden|access denied|access_denied|permission denied|"
            + "authentication required|authentication failed|unauthenticated|not authenticated|"
            + "not authorized|bad credentials|login required|invalid token|invalid api key|missing api key|"
            + "missing credentials)";
    private static final String SEPARATOR = "[:\\-–—]";
    private static final String DETAIL = "(?:\\s*+[^\\r\\n]++|[\\r\\n]*+[^\\S\\r\\n]\\s*+)";
    private static final String CLOSING = "\\s*+(?:\\]\\s*+)?(?:[.!]\\s*+)?";
    private static final String ENDING = "(?:\\s*+" + SEPARATOR + DETAIL + ")?" + CLOSING;
    private static final String UNAUTHORIZED_ACCESS = "unauthorized access(?:[^\\r\\n]*+" + ENDING
            + "|[^\\r\\n]*?" + SEPARATOR + "(?=[^\\S\\r\\n]*+[\\r\\n])" + DETAIL + CLOSING + ")";
    private static final Pattern REFUSAL =
            Pattern.compile(LEAD + "(?:" + PHRASE + ENDING + "|" + UNAUTHORIZED_ACCESS + ")");
    private static final List<String> STATUS_KEYS = List.of("code", "status", "status_code", "http_status");
    private static final List<String> CONTENT_KEYS = List.of("content", "contents", "messages");

    private RefusalText() {}

    static boolean refusesBody(String body, List<JsonNode> messages) {
        return body != null && refusalText(body)
                || messages.stream().anyMatch(RefusalText::refusesMessage);
    }

    private static boolean refusesMessage(JsonNode message) {
        JsonNode result = message.path("result");
        boolean toolError = result.path("isError").asBoolean(false);
        return refuses(message.get("error"))
                || CredentialRequirementText.statedIn(message.get("error"))
                || toolError && (refuses(result) || CredentialRequirementText.statedIn(result.get("content")))
                || refuses(result.get("error"))
                || result.isObject() && refusesResult(result);
    }

    static boolean refusesResult(JsonNode result) {
        return CONTENT_KEYS.stream()
                .map(result::path)
                .filter(JsonNode::isArray)
                .flatMap(entries -> JsonNodes.elements(entries).stream())
                .map(entry -> entry.path("text"))
                .filter(JsonNode::isTextual)
                .anyMatch(text -> refuses(text) || embeddedErrorRefuses(text.asText()));
    }

    static boolean refuses(JsonNode node) {
        return refuses(node, 0);
    }

    private static boolean refuses(JsonNode node, int depth) {
        if (node == null || depth > MAX_DEPTH) {
            return false;
        }
        if (node.isTextual()) {
            return refusalText(node.asText());
        }
        if (node.isObject()) {
            return JsonNodes.fields(node).stream().anyMatch(field ->
                    refusalStatus(field.getKey(), field.getValue()) || refuses(field.getValue(), depth + 1));
        }
        return node.isArray() && JsonNodes.elements(node).stream().anyMatch(element -> refuses(element, depth + 1));
    }

    private static boolean refusalText(String text) {
        return text.length() <= MAX_TEXT_LENGTH && REFUSAL.matcher(text.toLowerCase(Locale.ROOT)).matches();
    }

    private static boolean embeddedErrorRefuses(String text) {
        return JsonRpcMessages.parsed(text)
                .map(payload -> payload.get("error"))
                .filter(error -> error.isTextual() || error.isObject() || error.isArray())
                .map(RefusalText::refuses)
                .orElse(false);
    }

    private static boolean refusalStatus(String key, JsonNode value) {
        return STATUS_KEYS.contains(key.toLowerCase(Locale.ROOT)) && value.isNumber()
                && (value.asLong() == 401 || value.asLong() == 403);
    }
}
