package com.mcpscanner.checks.catalog.ssrffilterbypass;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.ConsolidationAction;
import burp.api.montoya.scanner.audit.insertionpoint.AuditInsertionPoint;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckLog;
import com.mcpscanner.checks.api.ConnectionScoped;
import com.mcpscanner.checks.api.InsertionPointCheck;
import com.mcpscanner.checks.api.LateIssueSink;
import com.mcpscanner.checks.api.RateLimitedProbing;
import com.mcpscanner.checks.api.SkipReason;
import com.mcpscanner.checks.api.SkipSubject;
import com.mcpscanner.mcp.SsrfProbeSchemes;
import com.mcpscanner.checks.issue.IssueIdentity;
import com.mcpscanner.checks.shared.collaborator.CollaboratorWatch;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.BurpNativeJsonRpcFields;

import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;
import java.util.concurrent.atomic.AtomicReference;

public final class SsrfFilterBypassCheck implements InsertionPointCheck, ConnectionScoped {

    private static final SkipReason NOT_FETCH_FIELD =
            SkipReason.notApplicable("not a URL-valued MCP argument");
    private static final SkipReason COLLABORATOR_UNAVAILABLE =
            SkipReason.prerequisiteMissing("Burp Collaborator is unavailable");
    private static final SkipReason NO_SERVER_ADDRESS =
            SkipReason.prerequisiteMissing("the Burp Collaborator server has no IPv4 address to spell");
    private static final SkipReason ALREADY_REPORTED =
            SkipReason.alreadyAudited("a filter bypass in this field is already reported at this endpoint");
    private static final SkipReason NO_PAYLOAD = SkipReason.prerequisiteMissing("Burp Collaborator issued no payload");

    private final CheckLog log;
    private final RateLimitedProbing rateLimited;
    private final CollaboratorWatch watch;
    private final LateIssueSink lateIssues;
    private final FetchFields fetchFields;
    private final Supplier<SsrfProbeSchemes> schemes;
    private final SsrfFilterBypassIssues issues = new SsrfFilterBypassIssues(SsrfFilterBypassDescriptor.DESCRIPTOR);
    private final AtomicReference<ReportedFields> reported = new AtomicReference<>(new ReportedFields());
    private final AtomicReference<TrialsPerTool> trials = new AtomicReference<>(new TrialsPerTool());

    public SsrfFilterBypassCheck(McpEventLog eventLog, CollaboratorWatch watch, LateIssueSink lateIssues,
                                 BurpNativeJsonRpcFields burpNativeFields) {
        this(eventLog, watch, lateIssues, burpNativeFields, () -> SsrfProbeSchemes.BOTH);
    }

    public SsrfFilterBypassCheck(McpEventLog eventLog, CollaboratorWatch watch, LateIssueSink lateIssues,
                                 BurpNativeJsonRpcFields burpNativeFields, Supplier<SsrfProbeSchemes> schemes) {
        this.log = new CheckLog(eventLog, SsrfFilterBypassDescriptor.DESCRIPTOR.id());
        this.rateLimited = new RateLimitedProbing(log);
        this.watch = watch;
        this.lateIssues = lateIssues;
        this.fetchFields = new FetchFields(burpNativeFields);
        this.schemes = schemes;
    }

    @Override
    public CheckDescriptor descriptor() {
        return SsrfFilterBypassDescriptor.DESCRIPTOR;
    }

    @Override
    public boolean requiresReply() {
        return true;
    }

    @Override
    public List<AuditIssue> audit(HttpRequestResponse base, AuditInsertionPoint insertionPoint, Http http) {
        String subject = SkipSubject.field(base, insertionPoint);
        Optional<FetchField> field = fetchFields.of(base.request(), insertionPoint);
        if (field.isEmpty()) {
            log.notRun(subject, NOT_FETCH_FIELD);
            return List.of();
        }
        if (reported.get().contains(base.request(), field.get())) {
            log.notRun(subject, ALREADY_REPORTED);
            return List.of();
        }
        if (!admitted(base, field.get(), subject)) {
            return List.of();
        }
        SsrfProbeSchemes selectedSchemes = schemes.get();
        if (selectedSchemes == SsrfProbeSchemes.HTTP_ONLY && !watch.available()) {
            log.notRunOncePerLoad(subject, COLLABORATOR_UNAVAILABLE);
            return List.of();
        }
        Optional<Ipv4Literal> collaborator = watch.available()
                ? watch.serverIpv4().map(Ipv4Literal::of) : Optional.empty();
        if (selectedSchemes == SsrfProbeSchemes.HTTP_ONLY && collaborator.isEmpty()) {
            log.notRunOncePerLoad(subject, NO_SERVER_ADDRESS);
            return List.of();
        }
        return rateLimited.run(subject, http, sends -> {
            FieldProbe probe = new FieldProbe(base, insertionPoint, field.get(), sends, subject);
            boolean filterShown = true;
            for (String scheme : serverSchemeFirst(selectedSchemes, base)) {
                if (!filterShown) {
                    log.notRun(subject, noFilterOnAnotherScheme(scheme));
                } else if (scheme.equals("http") && collaborator.isEmpty()) {
                    notRunWithoutCollaborator(subject);
                } else {
                    filterShown = probe(probe, collaborator, scheme);
                }
            }
            return List.of();
        });
    }

    @Override
    public ConsolidationAction consolidate(AuditIssue existingIssue, AuditIssue newIssue) {
        return IssueIdentity.keepStrongerOfSameSubject(existingIssue, newIssue);
    }

    @Override
    public void clearConnectionState() {
        reported.set(new ReportedFields());
        trials.set(new TrialsPerTool());
    }

    private static List<String> serverSchemeFirst(SsrfProbeSchemes selected, HttpRequestResponse base) {
        String serverScheme = base.httpService().secure() ? "https" : "http";
        return selected.schemes().stream().sorted(Comparator.comparing(scheme -> !scheme.equals(serverScheme)))
                .toList();
    }

    private static SkipReason noFilterOnAnotherScheme(String scheme) {
        return SkipReason.notApplicable(scheme + " probes skipped: loopback URLs over another scheme were not "
                + "refused alike on two ports, and an address filter does not depend on the scheme");
    }

    private boolean probe(FieldProbe probe, Optional<Ipv4Literal> collaborator, String scheme) {
        FieldSender confirmer = probe.confirmer();
        LeadSearch search = new LeadFinder(probe.prober(), confirmer, probe.targetPort(), scheme).search();
        if (search.stopped().isPresent()) {
            log.notRun(probe.subject(), search.stopped().get());
            return !search.stopped().get().equals(LeadFinder.NO_FILTER);
        }
        if (search.leads().isEmpty()) {
            log.debug("every loopback spelling and name was refused for " + probe.subject());
            return true;
        }
        if (scheme.equals("https") && reportShownPage(probe, search)) {
            return true;
        }
        if (collaborator.isEmpty()) {
            notRunWithoutCollaborator(probe.subject());
            return true;
        }
        List<ControlledLead> controlled = watch.probing(payloads ->
                ControlledLead.send(confirmer, collaborator.get(), search.leads(), payloads, scheme));
        if (controlled.size() < search.leads().size()) {
            log.notRun(probe.subject(), NO_PAYLOAD);
        }
        watchControls(probe, search.refusal().orElseThrow(), controlled);
        return true;
    }

    private boolean reportShownPage(FieldProbe probe, LeadSearch search) {
        TargetPage page = probe.targetPage();
        if (page.returnedBodyIn(search.refusal().orElseThrow().evidence())) {
            return false;
        }
        return search.leads().stream().filter(lead -> page.returnedBodyIn(lead.loopback())).findFirst()
                .map(lead -> reportPage(probe, search.refusal().orElseThrow(), lead, page)).orElse(false);
    }

    private boolean reportPage(FieldProbe probe, Refusal refusal, Lead lead, TargetPage page) {
        ReportedFields connectionFields = reported.get();
        if (!connectionFields.add(probe.base().request(), probe.field())) {
            return false;
        }
        Refusal keptRefusal = new Refusal(kept(refusal.evidence()), refusal.signature());
        Lead keptLead = lead.withLoopback(kept(lead.loopback()));
        lateIssues.report(this, List.of(issues.issue(new PageBypassFinding(watch.kept(probe.base()), probe.field(),
                keptRefusal, keptLead, watch.kept(page.exchange().orElseThrow())))));
        log.info("reported " + SsrfFilterBypassIssues.NAME + " for " + probe.field().subject());
        return true;
    }

    private void watchControls(FieldProbe probe, Refusal refusal, List<ControlledLead> controlled) {
        if (controlled.isEmpty()) {
            return;
        }
        TargetPage page = probe.targetPage();
        ReportedFields connectionFields = reported.get();
        HttpRequestResponse base = watch.kept(probe.base());
        Refusal keptRefusal = new Refusal(kept(refusal.evidence()), refusal.signature());
        watch.watch(controlled.stream().map(ControlledLead::payload).toList(),
                new WatchedBypass(controlled.stream().map(this::kept).toList(), (proven, observed) ->
                        report(connectionFields, new BypassFinding(base, probe.field(), keptRefusal, proven,
                                observed, page))));
    }

    private boolean admitted(HttpRequestResponse base, FetchField field, String subject) {
        TrialsPerTool connectionTrials = trials.get();
        if (connectionTrials.admit(base.request(), field)) {
            return true;
        }
        if (connectionTrials.firstRefusal(base.request(), field)) {
            log.notRun(subject, new SkipReason(SkipReason.Kind.BUDGET_EXHAUSTED, "trials already ran for "
                    + TrialsPerTool.MOST_URL_ARGUMENTS + " URL-valued arguments of " + field.operation()
                    + "; its other URL-valued arguments are skipped"));
        }
        return false;
    }

    private void notRunWithoutCollaborator(String subject) {
        log.notRunOncePerLoad(subject, watch.available() ? NO_SERVER_ADDRESS : COLLABORATOR_UNAVAILABLE);
    }

    private ControlledLead kept(ControlledLead lead) {
        return new ControlledLead(lead.lead().withLoopback(kept(lead.lead().loopback())), lead.payload(),
                kept(lead.control()));
    }

    private SentUrl kept(SentUrl sent) {
        return sent.kept(watch.kept(sent.exchange()));
    }

    private void report(ReportedFields connectionFields, BypassFinding finding) {
        if (connectionFields.add(finding.base().request(), finding.field())) {
            log.info("reported " + SsrfFilterBypassIssues.NAME + " for " + finding.field().subject());
            lateIssues.report(this, List.of(issues.issue(finding)));
        }
    }

    @Override
    public int seedCallsPerRun() {
        return 0;
    }
}
