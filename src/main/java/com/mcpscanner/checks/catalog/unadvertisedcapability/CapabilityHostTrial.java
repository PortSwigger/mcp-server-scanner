package com.mcpscanner.checks.catalog.unadvertisedcapability;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.checks.api.CheckLog;
import com.mcpscanner.checks.api.HostSettlement;
import com.mcpscanner.checks.api.HostTrial;
import com.mcpscanner.checks.api.HostTrialResult;
import com.mcpscanner.checks.api.SkipReason;
import com.mcpscanner.checks.shared.jsonrpc.JsonRpcEnvelope;
import com.mcpscanner.checks.shared.session.ProbeSessions;
import com.mcpscanner.checks.shared.session.SessionCleanup;
import com.mcpscanner.core.connection.HttpProbeSession;
import com.mcpscanner.mcp.ScanSelections;
import com.mcpscanner.mcp.capability.ProbeInputs;

import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;

final class CapabilityHostTrial implements HostTrial {

    private static final SkipReason LEGACY_SSE =
            SkipReason.notApplicable("probe sessions cannot be opened at a legacy SSE message URL");
    private static final SkipReason NOT_ANSWERED =
            SkipReason.notApplicable("needs an answered (2xx) JSON-RPC request");
    private static final SkipReason NO_CAPABILITIES = SkipReason.prerequisiteMissing(
            "the probe session's initialize reply carried no capabilities object to compare against");

    private static final SkipReason NOTHING_TO_PROBE = SkipReason.notApplicable(
            "the server advertises every capability this check covers, or no probe had a well-formed request");
    private static final SkipReason UNANSWERED = SkipReason.transportFailure("no probe got an HTTP response");

    private final ProbeSessions sessions;
    private final UnadvertisedCapabilityIssues issues;
    private final ScanSelections selections;
    private final CheckLog log;

    CapabilityHostTrial(ProbeSessions sessions, UnadvertisedCapabilityIssues issues, ScanSelections selections,
                        CheckLog log) {
        this.sessions = sessions;
        this.issues = issues;
        this.selections = selections;
        this.log = log;
    }

    @Override
    public Optional<SkipReason> whyNotApplicable(HttpRequestResponse base) {
        return answeredRequest(base) ? Optional.empty() : Optional.of(NOT_ANSWERED);
    }

    @Override
    public HostTrialResult run(HttpRequestResponse base, Http http) {
        ProbeTraffic traffic = new ProbeTraffic();
        Optional<HttpProbeSession> session;
        try {
            session = sessions.openHttp(base, http, traffic);
        } catch (RuntimeException refused) {
            log.notRun(subject(base), traffic.throttled() ? SkipReason.rateLimited()
                    : SkipReason.prerequisiteMissing("the server did not open a probe session: " + refused.getMessage()));
            return new HostTrialResult(List.of(), HostSettlement.NOT_PROBED);
        }
        if (session.isEmpty()) {
            log.notRun(subject(base), LEGACY_SSE);
            return HostTrialResult.settled(List.of());
        }
        try {
            return judged(base, session.get(), traffic);
        } finally {
            SessionCleanup.delete(session.get());
        }
    }

    private HostTrialResult judged(HttpRequestResponse base, HttpProbeSession session, ProbeTraffic traffic) {
        Optional<InitializeReply> initialize = InitializeReply.in(traffic);
        if (initialize.isEmpty()) {
            log.notRun(subject(base), NO_CAPABILITIES);
            return new HostTrialResult(List.of(), HostSettlement.NOT_PROBED);
        }
        CapabilityProbing probing = new CapabilityProbing(new ProbeSender(session, traffic), log, base.request().url());
        ProbeFindings findings = probing.run(initialize.get().advertised(), selectedItems(base));
        if (traffic.throttled()) {
            log.notRun(subject(base), SkipReason.rateLimited());
            return new HostTrialResult(List.of(), HostSettlement.INCONCLUSIVE);
        }
        if (!probing.probedAnything()) {
            log.notRun(subject(base), NOTHING_TO_PROBE);
            return HostTrialResult.settled(List.of());
        }
        if (!findings.reached()) {
            log.notRun(subject(base), UNANSWERED);
            return new HostTrialResult(List.of(), HostSettlement.INCONCLUSIVE);
        }
        log.info("decision on " + base.request().url() + ": " + findings.summary());
        return HostTrialResult.settled(issues.issueFor(findings, initialize.get(), base.request().url()).stream().toList());
    }

    private ProbeInputs selectedItems(HttpRequestResponse base) {
        String seed = base.request().bodyToString();
        return ProbeInputs.fromRequests(Stream.concat(Stream.of(seed), selections.requestsScannedWith(seed).stream())
                .toList());
    }

    private static boolean answeredRequest(HttpRequestResponse base) {
        JsonRpcEnvelope envelope = JsonRpcEnvelope.of(base.request());
        return envelope.method().isPresent() && !envelope.notification()
                && base.response() != null && base.response().statusCode() / 100 == 2;
    }
}
