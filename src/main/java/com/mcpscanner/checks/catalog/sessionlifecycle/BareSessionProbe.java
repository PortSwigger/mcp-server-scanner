package com.mcpscanner.checks.catalog.sessionlifecycle;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.checks.api.SkipReason;
import com.mcpscanner.checks.shared.session.ProbeEndpoint;
import com.mcpscanner.checks.shared.session.SessionCleanup;
import com.mcpscanner.checks.shared.session.SessionRefusal;
import com.mcpscanner.core.connection.HttpProbeSession;
import com.mcpscanner.core.protocol.McpRequests;

import java.util.Optional;

final class BareSessionProbe {

    private final ProbeEndpoint endpoint;
    private final ProbeTraffic traffic;
    private final PingRequests pings;
    private final SessionEnforcement enforcement;
    private final BareToolCallProbe toolCalls;
    private final SkipLog test;

    BareSessionProbe(ProbeEndpoint endpoint, ProbeTraffic traffic, PingRequests pings,
                     SessionEnforcement enforcement, BareToolCallProbe toolCalls, SkipLog test) {
        this.endpoint = endpoint;
        this.traffic = traffic;
        this.pings = pings;
        this.enforcement = enforcement;
        this.toolCalls = toolCalls;
        this.test = test;
    }

    Optional<BareSessionUse> probe(HttpProbeSession session) {
        String version = session.session().version();
        Optional<HttpRequestResponse> refusedWithoutSession = send(pings.withoutSession(version))
                .filter(SessionRefusal::refuses);
        if (refusedWithoutSession.isEmpty()) {
            return skip(SkipReason.notApplicable("a ping without a session or credentials was not refused"));
        }
        Optional<HttpRequestResponse> anonymousInitializeRefused = anonymousInitializeRefusal();
        if (anonymousInitializeRefused.isEmpty()) {
            return Optional.empty();
        }
        Optional<HttpRequestResponse> unissuedIdRefused = enforcement.unissuedIdWithoutCredentials(session)
                .filter(SessionRefusal::refuses);
        if (unissuedIdRefused.isEmpty()) {
            return skip(SkipReason.prerequisiteMissing("a never-issued ID without credentials was not refused"));
        }
        return send(pings.withSession(version, session.session().sessionId()))
                .filter(PingReplies::answered)
                .flatMap(bare -> confirmed(new BareSessionUse(refusedWithoutSession.get(),
                        anonymousInitializeRefused.get(), unissuedIdRefused.get(), bare, Optional.empty()),
                        toolCalls.probe(session)));
    }

    private Optional<BareSessionUse> confirmed(BareSessionUse pingProof, ToolCallTrial toolCall) {
        if (toolCall.refuted()) {
            return skip(SkipReason.notApplicable("a tool call with only the session ID was refused, so the ping "
                    + "alone skipped authentication"));
        }
        if (toolCall.proof().isEmpty() && !SessionRefusal.requiresCredentials(pingProof.refusedWithoutSession())) {
            return skip(SkipReason.prerequisiteMissing("a ping without a session was refused with HTTP "
                    + pingProof.refusedWithoutSession().response().statusCode() + ", not for missing credentials, "
                    + "and no tool call showed that the session ID alone authenticates"));
        }
        return Optional.of(pingProof.withToolCall(toolCall.proof()));
    }

    private Optional<HttpRequestResponse> anonymousInitializeRefusal() {
        int mark = traffic.mark();
        try {
            return publicSession(endpoint.openWithoutCredentials());
        } catch (RuntimeException refused) {
            Optional<HttpRequestResponse> refusal =
                    traffic.firstSince(mark).filter(SessionRefusal::requiresCredentials);
            return refusal.isPresent() ? refusal
                    : skip(SkipReason.notApplicable("an anonymous initialize was not refused for missing credentials"));
        }
    }

    private Optional<HttpRequestResponse> publicSession(HttpProbeSession anonymous) {
        try {
            return skip(SkipReason.notApplicable("an anonymous initialize opened a session "
                    + anonymous.sessionId().orElse("without an ID") + ", so sessions are public"));
        } finally {
            SessionCleanup.delete(anonymous);
        }
    }

    private <T> Optional<T> skip(SkipReason reason) {
        test.notRun(reason, traffic);
        return Optional.empty();
    }

    private Optional<HttpRequestResponse> send(McpRequests.Request request) {
        return traffic.lastExchangeOf(() -> endpoint.sendWithoutCredentials(request));
    }
}
