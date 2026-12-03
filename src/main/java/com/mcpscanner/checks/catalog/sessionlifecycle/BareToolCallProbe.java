package com.mcpscanner.checks.catalog.sessionlifecycle;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.checks.api.SkipReason;
import com.mcpscanner.checks.api.crossidentity.ChangingFields;
import com.mcpscanner.checks.api.crossidentity.ResultComparison;
import com.mcpscanner.checks.shared.auth.oracle.ReplyResults;
import com.mcpscanner.checks.shared.session.ProbeEndpoint;
import com.mcpscanner.checks.shared.session.SessionRefusal;
import com.mcpscanner.core.connection.HttpProbeSession;
import com.mcpscanner.mcp.ScannedToolCall;

import java.util.List;
import java.util.Optional;

final class BareToolCallProbe {

    private final ProbeEndpoint endpoint;
    private final ProbeTraffic traffic;
    private final List<ScannedToolCall> selected;
    private final SkipLog test;
    private final ToolCallRequests requests = new ToolCallRequests();
    private final ReplyResults results = new ReplyResults();

    BareToolCallProbe(ProbeEndpoint endpoint, ProbeTraffic traffic, List<ScannedToolCall> selected, SkipLog test) {
        this.endpoint = endpoint;
        this.traffic = traffic;
        this.selected = List.copyOf(selected);
        this.test = test;
    }

    ToolCallTrial probe(HttpProbeSession session) {
        if (selected.isEmpty()) {
            return untested(SkipReason.notApplicable("no tool was selected for this scan, so no tool is called"));
        }
        String version = session.session().version();
        String sessionId = session.session().sessionId();
        Optional<JsonNode> listing = traffic.lastExchangeOf(() -> endpoint.send(requests.toolsList(version, sessionId)))
                .flatMap(results::successfulResult);
        SelectedToolCaller caller = new SelectedToolCaller(endpoint, traffic, requests, version,
                SelectedToolChoice.preferred(selected, listing).orElseThrow());
        ToolCallTrial trial = prove(caller, sessionId);
        reportWriteCalls(caller);
        return trial;
    }

    private ToolCallTrial prove(SelectedToolCaller caller, String sessionId) {
        Optional<HttpRequestResponse> withCredentials = caller.withCredentials(sessionId);
        Optional<JsonNode> baseline = withCredentials.flatMap(results::resultReachingTool);
        if (baseline.isEmpty()) {
            return untested(SkipReason.prerequisiteMissing("calling " + caller.tool().name()
                    + " with credentials did not reach the tool (no result and no tool error)"));
        }
        Optional<HttpRequestResponse> withSessionOnly = caller.withSessionOnly(sessionId);
        if (withSessionOnly.filter(results::refused).isPresent()) {
            return ToolCallTrial.refutedBySessionOnlyRefusal();
        }
        ChangingFields changing = changingFields(caller, sessionId, baseline.get());
        if (withSessionOnly.flatMap(results::resultReachingTool)
                .filter(result -> ResultComparison.of(baseline.get(), result, changing).same()).isEmpty()) {
            return untested(SkipReason.prerequisiteMissing("calling " + caller.tool().name()
                    + " with only the session ID neither returned the same result nor was refused"
                    + exactOnly(baseline.get())));
        }
        return withUnissuedIdRefused(caller, withCredentials.get(), withSessionOnly.get());
    }

    private static String exactOnly(JsonNode baseline) {
        return ResultComparison.tolerant(baseline) ? ""
                : " (the result is too large to compare value by value, so only an identical result counts)";
    }

    private ChangingFields changingFields(SelectedToolCaller caller, String sessionId, JsonNode baseline) {
        if (caller.tool().mayWrite()) {
            return ChangingFields.NONE;
        }
        return ChangingFields.learnedOnDemand(() -> caller.withCredentials(sessionId)
                .flatMap(results::resultReachingTool)
                .map(again -> ChangingFields.between(baseline, again))
                .orElse(ChangingFields.NONE));
    }

    private ToolCallTrial withUnissuedIdRefused(SelectedToolCaller caller, HttpRequestResponse withCredentials,
                                                HttpRequestResponse withSessionOnly) {
        Optional<HttpRequestResponse> unissuedIdRefused = caller.withUnissuedIdOnly().filter(SessionRefusal::refuses);
        if (unissuedIdRefused.isEmpty()) {
            return untested(SkipReason.prerequisiteMissing("calling " + caller.tool().name()
                    + " with a never-issued session ID and no credentials was not refused"));
        }
        return ToolCallTrial.proven(new SessionOnlyToolCall(caller.tool(), caller.calls(), withCredentials,
                withSessionOnly, unissuedIdRefused.get()));
    }

    private void reportWriteCalls(SelectedToolCaller caller) {
        if (caller.tool().mayWrite()) {
            test.log().info(test.subject() + " called " + caller.tool().name() + ", a selected tool that may write, "
                    + caller.calls() + " times, each with the arguments " + caller.tool().arguments());
        }
    }

    private ToolCallTrial untested(SkipReason reason) {
        test.notRun(reason, traffic);
        return ToolCallTrial.untested();
    }
}
