package com.mcpscanner.checks.catalog.ssrffilterbypass;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.checks.api.HostKey;

import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

final class TrialsPerTool {

    static final int MOST_URL_ARGUMENTS = 4;

    private record Tool(HostKey host, String path, String operation) {
    }

    private final Map<Tool, Set<String>> trialled = new ConcurrentHashMap<>();
    private final Set<Tool> refused = ConcurrentHashMap.newKeySet();

    boolean admit(HttpRequest base, FetchField field) {
        Set<String> fields = trialled.computeIfAbsent(tool(base, field), ignored -> ConcurrentHashMap.newKeySet());
        synchronized (fields) {
            return fields.contains(field.name()) || fields.size() < MOST_URL_ARGUMENTS && fields.add(field.name());
        }
    }

    boolean firstRefusal(HttpRequest base, FetchField field) {
        return refused.add(tool(base, field));
    }

    private static Tool tool(HttpRequest base, FetchField field) {
        return new Tool(HostKey.of(base.httpService()), base.pathWithoutQuery(), field.operation());
    }
}
