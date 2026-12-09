package com.mcpscanner.access.comparison;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.mcpscanner.access.AccessComparisonRun;
import com.mcpscanner.checks.api.CheckLog;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalRoster;
import com.mcpscanner.checks.api.crossidentity.ComparedPrincipals;
import com.mcpscanner.checks.api.crossidentity.DecisionLog;
import com.mcpscanner.checks.api.crossidentity.OperationReply;
import com.mcpscanner.checks.api.crossidentity.OperationSeed;
import com.mcpscanner.checks.api.crossidentity.OwnerSelection;

import java.util.List;
import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.concurrent.atomic.AtomicReference;

final class CrossIdentityComparisonRun implements AccessComparisonRun {

    private final PrincipalRoster roster;
    private final ComparisonContext context;
    private final CheckLog log;
    private final SameCredentialNotice notice;
    private final AccessIssues issues;
    private final SyntheticCalls synthetic;
    private final FailOpenRollup failOpen;
    private final AtomicReference<Optional<String>> liveSession = new AtomicReference<>(Optional.empty());

    CrossIdentityComparisonRun(PrincipalRoster roster, ComparisonContext context, CheckLog log,
                               SameCredentialNotice notice, SyntheticCalls synthetic) {
        this.synthetic = synthetic;
        this.roster = roster;
        this.context = context;
        this.log = log;
        this.notice = notice;
        this.issues = new AccessIssues(context.ports().replays());
        this.failOpen = new FailOpenRollup(issues);
    }

    @Override
    public List<AuditIssue> compare(HttpRequestResponse ownerExchange, Executor identities) {
        return OperationSeed.of(ownerExchange.request())
                .map(seed -> compare(seed, ownerExchange, identities))
                .orElse(List.of());
    }

    private List<AuditIssue> compare(OperationSeed seed, HttpRequestResponse ownerExchange, Executor identities) {
        seed.sessionId().ifPresent(sessionId -> liveSession.set(Optional.of(sessionId)));
        Principal owner = OwnerSelection.of(seed.request(), roster);
        ComparedPrincipals principals = ComparedPrincipals.of(roster, owner);
        principals.copies().forEach(notice::notice);
        DecisionLog decisions = new DecisionLog(log, seed.label());
        OperationReply ownerReply = new OwnerChangingFields(context, decisions).baseline(seed, ownerExchange);
        SyntheticReplies replies = synthetic.call(seed, ownerReply,
                new Outcomes(context.ports().outcomes(), seed.item()), new PrincipalFanOut(identities));
        failOpen.record(seed, failOpenTrials(seed, owner, ownerReply, replies, decisions));
        if (principals.compared().isEmpty()) {
            decisions.record("no_peer_profile");
            return List.of();
        }
        return new ItemComparison(seed, owner, principals.compared(), context, decisions, replies, identities)
                .compare(ownerReply).stream().map(finding -> issues.render(seed, finding)).toList();
    }

    private List<FailOpenTrial> failOpenTrials(OperationSeed seed, Principal owner, OperationReply ownerReply,
                                               SyntheticReplies replies, DecisionLog decisions) {
        List<FailOpenTrial> trials = new FailOpenFindings(seed, owner,
                context.ports().references().of(owner, seed.item()),
                GuestViewConfirmation.of(seed, context.ports().replays(), synthetic))
                .trials(ownerReply, replies, context.ports().expectations().expectationFor(seed.item()));
        trials.stream().flatMap(trial -> trial.finding().stream()).forEach(finding -> {
            decisions.about(finding.principal().name()).record("fail_open:" + finding.family());
            replies.outcomes().recordFinding(finding.principal(), finding.accessFinding(owner));
        });
        return trials;
    }

    @Override
    public List<AuditIssue> finish() {
        return failOpen.issues();
    }

    @Override
    public void close() {
        context.sessions().deleteAll(liveSession.get());
    }
}
