package com.mcpscanner.scan;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.mcp.ScannedToolCall;
import com.mcpscanner.scan.request.GeneratedScan;
import com.mcpscanner.scan.request.RequestFamily;
import com.mcpscanner.scan.request.ScanMessage;
import com.mcpscanner.scan.request.ScanMessageRenderer;

import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;
import java.util.function.ToIntFunction;
import java.util.stream.IntStream;

public final class ToolCallEstimator {

    private static final int BASE_CALL = 1;

    private final ScanMessageRenderer renderer;
    private final Function<HttpRequestResponse, Map<String, Integer>> plannedRuns;
    private final ToIntFunction<String> callsPerRun;
    private final ScanFieldHolds fieldHolds;

    public ToolCallEstimator(ScanMessageRenderer renderer, Function<HttpRequestResponse, Map<String, Integer>> plannedRuns,
                             ToIntFunction<String> callsPerRun, ScanFieldHolds fieldHolds) {
        this.renderer = Objects.requireNonNull(renderer);
        this.plannedRuns = Objects.requireNonNull(plannedRuns);
        this.callsPerRun = Objects.requireNonNull(callsPerRun);
        this.fieldHolds = Objects.requireNonNull(fieldHolds);
    }

    public ToolCallEstimate estimate(String endpoint, GeneratedScan scan, Map<String, String> headers) {
        List<HttpRequest> requests = scan.messages().stream().map(message -> render(message, endpoint, headers)).toList();
        Runnable release = fieldHolds.hold(scan.messages(), requests);
        try {
            return new ToolCallEstimate(callsByTool(scan.messages(), requests));
        } finally {
            release.run();
        }
    }

    private Map<String, Integer> callsByTool(List<ScanMessage> messages, List<HttpRequest> requests) {
        Map<String, Integer> calls = new HashMap<>();
        IntStream.range(0, messages.size()).filter(i -> messages.get(i).family() == RequestFamily.TOOLS_CALL)
                .mapToObj(requests::get)
                .forEach(request -> ScannedToolCall.in(request.bodyToString()).ifPresent(call ->
                        calls.merge(call.name(), callsOn(request), Integer::sum)));
        return calls;
    }

    private int callsOn(HttpRequest request) {
        return BASE_CALL + plannedRuns.apply(EngineScanDestination.unanswered(request)).entrySet().stream()
                .mapToInt(runs -> runs.getValue() * callsPerRun.applyAsInt(runs.getKey())).sum();
    }

    private HttpRequest render(ScanMessage message, String endpoint, Map<String, String> headers) {
        return message.renderWith(renderer, endpoint, headers);
    }
}
