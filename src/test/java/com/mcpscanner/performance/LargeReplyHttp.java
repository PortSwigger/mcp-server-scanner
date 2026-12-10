package com.mcpscanner.performance;

import burp.api.montoya.http.HttpMode;
import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.ArrayNode;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.testutil.SendOnlyBurpHttp;

import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;

final class LargeReplyHttp extends SendOnlyBurpHttp {

    private static final Map<String, List<String>> JSON = Map.of("Content-Type", List.of("application/json"));
    private static final int MAX_ITEM_LENGTH = 2_000_000;

    private final String filler;
    private final int largeReplies;
    private final AtomicInteger sent = new AtomicInteger();
    private final AtomicLong answeringNanos = new AtomicLong();

    LargeReplyHttp(String filler, int largeReplies) {
        this.filler = filler;
        this.largeReplies = largeReplies;
    }

    long answeringNanos() {
        return answeringNanos.get();
    }

    @Override
    public HttpRequestResponse sendRequest(HttpRequest request) {
        return sendRequest(request, RequestOptions.requestOptions());
    }

    @Override
    public HttpRequestResponse sendRequest(HttpRequest request, HttpMode httpMode) {
        return sendRequest(request);
    }

    @Override
    public HttpRequestResponse sendRequest(HttpRequest request, HttpMode httpMode, String connectionId) {
        return sendRequest(request);
    }

    @Override
    public List<HttpRequestResponse> sendRequests(List<HttpRequest> requests) {
        return requests.stream().map(this::sendRequest).toList();
    }

    @Override
    public List<HttpRequestResponse> sendRequests(List<HttpRequest> requests, HttpMode httpMode) {
        return sendRequests(requests);
    }

    @Override
    public HttpRequestResponse sendRequest(HttpRequest request, RequestOptions options) {
        long start = System.nanoTime();
        String text = sent.getAndIncrement() < largeReplies ? filler : "";
        byte[] body = reply(request.bodyToString(), text).getBytes(StandardCharsets.UTF_8);
        HttpRequestResponse exchange = HttpRequestResponse.httpRequestResponse(request, rawResponse(200, JSON, body));
        answeringNanos.addAndGet(System.nanoTime() - start);
        return exchange;
    }

    private static String reply(String requestBody, String text) {
        ObjectNode reply = McpObjectMapper.INSTANCE.createObjectNode().put("jsonrpc", "2.0");
        reply.set("id", requestId(requestBody));
        ArrayNode content = reply.putObject("result").putArray("content");
        content.addObject().put("type", "text").put("text", requestBody);
        for (int start = 0; start < text.length(); start += MAX_ITEM_LENGTH) {
            content.addObject().put("type", "text")
                    .put("text", text.substring(start, Math.min(text.length(), start + MAX_ITEM_LENGTH)));
        }
        return reply.toString();
    }

    private static JsonNode requestId(String requestBody) {
        try {
            JsonNode id = McpObjectMapper.INSTANCE.readTree(requestBody).get("id");
            return id == null ? McpObjectMapper.INSTANCE.getNodeFactory().numberNode(1) : id;
        } catch (Exception notJson) {
            return McpObjectMapper.INSTANCE.getNodeFactory().numberNode(1);
        }
    }
}
