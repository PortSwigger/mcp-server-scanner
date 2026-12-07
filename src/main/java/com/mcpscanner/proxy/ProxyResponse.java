package com.mcpscanner.proxy;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

record ProxyResponse(int statusCode, String contentType, String body, Map<String, List<String>> headers) {
    ProxyResponse {
        headers = Map.copyOf(headers);
    }

    ProxyResponse(int statusCode, String contentType, String body) {
        this(statusCode, contentType, body, Map.of());
    }

    ProxyResponse withHeader(String name, String value) {
        return withHeaders(Map.of(name, List.of(value)));
    }

    ProxyResponse withHeaders(Map<String, List<String>> added) {
        Map<String, List<String>> merged = new LinkedHashMap<>(headers);
        merged.putAll(added);
        return new ProxyResponse(statusCode, contentType, body, merged);
    }
}
