package com.mcpscanner.checks.catalog.unadvertisedcapability;

import burp.api.montoya.http.RequestOptions;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.client.ProtocolHttpRequest;
import com.mcpscanner.client.ProtocolHttpResponse;
import com.mcpscanner.testutil.FakeMcpServer;
import com.mcpscanner.testutil.ScriptedBurpHttp;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class CapabilityServer {

    static final String URL = "http://target.test/mcp";

    private static final Pattern ID = Pattern.compile("\"id\"\\s*:\\s*(\\d+)");
    private static final Map<String, List<String>> JSON = Map.of("Content-Type", List.of("application/json"));

    private final String capabilities;
    private final Map<String, String> results = new HashMap<>();
    private final Map<String, Integer> statuses = new HashMap<>();
    private final List<String> received = new CopyOnWriteArrayList<>();
    private String unknownMethodResult;
    private int unknownMethodStatus = 200;
    private String protocolVersion = FakeMcpServer.LEGACY_VERSION;

    private CapabilityServer(String capabilities) {
        this.capabilities = capabilities;
    }

    static CapabilityServer advertising(String capabilities) {
        return new CapabilityServer(capabilities);
    }

    CapabilityServer answering(String method, String result) {
        results.put(method, result);
        return this;
    }

    CapabilityServer answeringUnknownMethodsWith(String result) {
        unknownMethodResult = result;
        return this;
    }

    CapabilityServer failingUnknownMethodsWithStatus(int status) {
        unknownMethodStatus = status;
        return this;
    }

    CapabilityServer negotiating(String version) {
        protocolVersion = version;
        return this;
    }

    CapabilityServer refusingWithStatus(String method, int status) {
        statuses.put(method, status);
        return this;
    }

    ScriptedBurpHttp http() {
        return new ScriptedBurpHttp(request -> Optional.of(respond(request)));
    }

    HttpRequestResponse base(ScriptedBurpHttp http) {
        HttpRequestResponse base = http.sendRequest(HttpRequest.httpRequestFromUrl(URL).withMethod("POST")
                .withHeader("Content-Type", "application/json")
                .withHeader("Accept", "application/json, text/event-stream")
                .withHeader("Mcp-Session-Id", "live-session")
                .withHeader("MCP-Protocol-Version", FakeMcpServer.LEGACY_VERSION)
                .withBody("{\"jsonrpc\":\"2.0\",\"id\":7,\"method\":\"ping\",\"params\":{}}"),
                RequestOptions.requestOptions());
        received.clear();
        return base;
    }

    List<String> received() {
        return List.copyOf(received);
    }

    private ProtocolHttpResponse respond(ProtocolHttpRequest request) {
        if ("DELETE".equals(request.method())) {
            received.add("DELETE");
            return FakeMcpServer.exchange(request, 200, Map.of(), "");
        }
        String method = FakeMcpServer.method(request);
        received.add(method);
        if (method.startsWith("notifications/")) {
            return FakeMcpServer.exchange(request, 202, Map.of(), "");
        }
        if (statuses.containsKey(method)) {
            return FakeMcpServer.exchange(request, statuses.get(method), JSON, "");
        }
        if (method.equals("initialize")) {
            return FakeMcpServer.exchange(request, 200, Map.of("Content-Type", List.of("application/json"),
                    "Mcp-Session-Id", List.of("probe-session")), reply(request, "{\"protocolVersion\":\""
                    + protocolVersion + "\",\"capabilities\":" + capabilities
                    + ",\"serverInfo\":{\"name\":\"fixture\",\"version\":\"1\"}}"));
        }
        if (method.startsWith("mcp-scanner/") && unknownMethodStatus != 200) {
            return FakeMcpServer.exchange(request, unknownMethodStatus, Map.of(), "Bad Gateway");
        }
        String result = method.equals("ping") ? "{}" : results.getOrDefault(method, unknownMethodResult);
        return FakeMcpServer.exchange(request, 200, JSON, result == null ? methodNotFound(request) : reply(request, result));
    }

    private static String reply(ProtocolHttpRequest request, String result) {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id(request) + ",\"result\":" + result + "}";
    }

    private static String methodNotFound(ProtocolHttpRequest request) {
        return "{\"jsonrpc\":\"2.0\",\"id\":" + id(request)
                + ",\"error\":{\"code\":-32601,\"message\":\"Method not found\"}}";
    }

    private static String id(ProtocolHttpRequest request) {
        Matcher matcher = ID.matcher(request.body());
        return matcher.find() ? matcher.group(1) : "null";
    }
}
