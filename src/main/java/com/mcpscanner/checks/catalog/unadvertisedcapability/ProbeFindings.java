package com.mcpscanner.checks.catalog.unadvertisedcapability;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.mcp.capability.UnknownMethodControl;

import java.util.List;
import java.util.Optional;

record ProbeFindings(List<ProbeReply> admitted, int answered, boolean reached,
                     Optional<HttpRequestResponse> control, UnknownMethodControl.Outcome controlOutcome) {

    ProbeFindings {
        admitted = List.copyOf(admitted);
    }

    static ProbeFindings nothingAnswered(boolean reached) {
        return new ProbeFindings(List.of(), 0, reached, Optional.empty(), UnknownMethodControl.Outcome.UNANSWERED);
    }

    String summary() {
        if (answered == 0) {
            return "no unadvertised capability answered";
        }
        return admitted.size() + " of " + answered + " unadvertised methods answered with a valid result"
                + " (unknown-method control " + controlOutcome.name().toLowerCase() + ")";
    }
}
