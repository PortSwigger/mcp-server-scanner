package com.mcpscanner.checks.catalog.ssrffilterbypass;

import burp.api.montoya.http.message.requests.HttpRequest;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import com.mcpscanner.scan.field.McpFieldGenerator;

final class McpCallFields {

    private McpCallFields() {
    }

    static HttpRequest mcpRequest(String endpoint, String body) {
        return HttpRequest.httpRequestFromUrl(endpoint).withMethod("POST")
                .withHeader("Content-Type", "application/json")
                .withHeader("Accept", "application/json, text/event-stream")
                .withBody(body);
    }

    static AuditInsertionPoint field(HttpRequest request, String name) {
        return new McpFieldGenerator(() -> true).fieldsOf(request).stream()
                .filter(point -> point.name().equals(name)).findFirst().orElseThrow();
    }
}
