package com.mcpscanner.passive;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.mcp.McpObjectMapper;

import java.util.Arrays;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

final class RepeatInsensitiveText {

    private static final String HEAD_END = "\r\n\r\n";
    private static final Pattern VOLATILE_HEADER = Pattern.compile("(?i)(content-length|mcp-session-id|date)\\s*:.*");
    private static final String ANY_ID = "\"id\":_";

    private final Optional<Pattern> jsonRpcId;

    private RepeatInsensitiveText(Optional<Pattern> jsonRpcId) {
        this.jsonRpcId = jsonRpcId;
    }

    static RepeatInsensitiveText forRequest(String request) {
        return new RepeatInsensitiveText(jsonRpcIdOf(bodyOf(request))
                .map(id -> Pattern.compile("\"id\"\\s*:\\s*" + Pattern.quote(id) + "(?![\\w.+-])")));
    }

    String of(String message) {
        String body = bodyOf(message);
        String sameIdBody = jsonRpcId.map(id -> id.matcher(body).replaceAll(Matcher.quoteReplacement(ANY_ID)))
                .orElse(body);
        return stableHeadOf(message) + HEAD_END + sameIdBody;
    }

    private static String stableHeadOf(String message) {
        int end = message.indexOf(HEAD_END);
        String head = end < 0 ? message : message.substring(0, end);
        return Arrays.stream(head.split("\r\n"))
                .filter(line -> !VOLATILE_HEADER.matcher(line).matches())
                .collect(Collectors.joining("\r\n"));
    }

    private static String bodyOf(String message) {
        int end = message.indexOf(HEAD_END);
        return end < 0 ? "" : message.substring(end + HEAD_END.length());
    }

    private static Optional<String> jsonRpcIdOf(String body) {
        try {
            return Optional.ofNullable(McpObjectMapper.INSTANCE.readTree(body))
                    .filter(JsonNode::isObject).map(envelope -> envelope.get("id"))
                    .filter(id -> id.isNumber() || id.isTextual()).map(JsonNode::toString);
        } catch (JsonProcessingException notJson) {
            return Optional.empty();
        }
    }
}
