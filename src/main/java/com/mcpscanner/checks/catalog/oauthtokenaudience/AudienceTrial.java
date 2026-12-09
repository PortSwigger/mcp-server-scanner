package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.mcpscanner.checks.api.CheckLog;
import com.mcpscanner.checks.api.OAuthSkipLog;
import com.mcpscanner.checks.api.SkipReason;
import com.mcpscanner.checks.shared.oauth.OAuthHttp;

import java.net.URI;
import java.util.List;
import java.util.Optional;

final class AudienceTrial {

    private static final SkipReason OPAQUE = SkipReason.notApplicable(
            "the other token is not a JWT and its audience could not be learned, so it cannot be judged");
    private static final SkipReason FOR_THIS_SERVER = SkipReason.notApplicable(
            "the other token's audience names this server, so accepting it is correct");
    private static final SkipReason SHARED_AUDIENCE = SkipReason.notApplicable(
            "the other token carries an audience the server's own token also carries, so the server "
                    + "cannot tell them apart by audience");
    private static final SkipReason UNKNOWN_HELD_AUDIENCE = SkipReason.notApplicable(
            "the server's own token is opaque, so whether the other token's audience is one the server rightly "
                    + "accepts cannot be told");
    private static final SkipReason REFUSED = SkipReason.notApplicable(
            "the server refused the token issued for someone else");
    private static final SkipReason ALTERED_ACCEPTED = SkipReason.notApplicable(
            "the server also accepted the other token with an altered signature, so it does not verify "
                    + "signatures and acceptance says nothing about the audience");
    private static final SkipReason UNSIGNED = SkipReason.notApplicable(
            "the other token carries no signature, so whether the server verifies signatures cannot be shown");
    private static final SkipReason NOT_REPEATED = SkipReason.notApplicable(
            "the server accepted the other token once but not on the confirmation");

    private final HttpRequestResponse base;
    private final HeldBearer held;
    private final TokenReplays replays;
    private final OAuthHttp oauthHttp;
    private final ForeignTokenSources sources;
    private final CheckLog log;
    private final OAuthTokenAudienceIssues issues;
    private final String subject;

    AudienceTrial(HttpRequestResponse base, HeldBearer held, TokenReplays replays, OAuthHttp oauthHttp,
                  ForeignTokenSources sources, CheckLog log, OAuthTokenAudienceIssues issues) {
        this.base = base;
        this.held = held;
        this.replays = replays;
        this.oauthHttp = oauthHttp;
        this.sources = sources;
        this.log = log;
        this.issues = issues;
        this.subject = base.request().url();
    }

    List<AuditIssue> run() {
        Step<AudienceServer> server = new AudienceServerLookup(oauthHttp).lookup(base, held);
        if (server.value().isEmpty()) {
            return skipped(server.skipped().orElseThrow());
        }
        SkippedSources skippedSources = new SkippedSources();
        for (TokenSourceCandidate candidate : sources.candidates(server.value().get(), URI.create(subject))) {
            Step<ForeignTokenSource> source = candidate.source().get();
            if (source.value().isEmpty()) {
                skippedSources.add(candidate.label(), source.skipped().orElseThrow());
                continue;
            }
            Step<ReplayBaseline> baseline = replays.baseline();
            if (baseline.value().isEmpty()) {
                return skipped(baseline.skipped().orElseThrow());
            }
            TokenVerdict verdict = tried(server.value().get(), baseline.value().get(), source.value().get());
            if (verdict.endsTrial()) {
                verdict.skipped().ifPresent(this::skipped);
                return verdict.issues();
            }
            skippedSources.add(candidate.label(), verdict.skipped().orElseThrow());
        }
        return skipped(skippedSources.combined());
    }

    private TokenVerdict tried(AudienceServer server, ReplayBaseline baseline, ForeignTokenSource source) {
        Judgement judgement;
        try {
            Step<ForeignToken> token = source.obtainToken();
            judgement = token.value().<Judgement>map(foreign -> judge(server, baseline, foreign))
                    .orElseGet(() -> TokenVerdict.tryNextSource(token.skipped().orElseThrow()));
        } catch (RuntimeException | Error failure) {
            releaseAfter(source, failure);
            throw failure;
        }
        String afterwards = source.releaseAndDescribe();
        return judgement instanceof AcceptedForeignToken accepted
                ? reported(new AudienceFinding(base, baseline, held.clientId(), accepted, afterwards))
                : (TokenVerdict) judgement;
    }

    private static void releaseAfter(ForeignTokenSource source, Throwable failure) {
        try {
            source.releaseAndDescribe();
        } catch (RuntimeException cleanupFailure) {
            failure.addSuppressed(cleanupFailure);
        }
    }

    private TokenVerdict reported(AudienceFinding finding) {
        log.info("reported " + OAuthTokenAudienceIssues.NAME + " at " + subject);
        return TokenVerdict.reported(issues.issue(finding));
    }

    private Judgement judge(AudienceServer server, ReplayBaseline baseline, ForeignToken foreign) {
        Optional<SkipReason> unsuitable = unsuitable(server, foreign);
        if (unsuitable.isPresent()) {
            return TokenVerdict.tryNextSource(unsuitable.get());
        }
        return foreign.altered().map(altered -> replayed(baseline, foreign, altered))
                .orElseGet(() -> TokenVerdict.tryNextSource(UNSIGNED));
    }

    private Judgement replayed(ReplayBaseline baseline, ForeignToken foreign, String altered) {
        HttpRequestResponse accepted = replays.bearer(foreign.value());
        if (!replays.acceptedLike(baseline, accepted)) {
            return TokenVerdict.tryNextSource(REFUSED);
        }
        HttpRequestResponse tampered = replays.bearer(altered);
        if (!replays.refused(tampered)) {
            return TokenVerdict.endTrial(ALTERED_ACCEPTED);
        }
        if (!replays.acceptedLike(baseline, replays.bearer(foreign.value()))) {
            return TokenVerdict.tryNextSource(NOT_REPEATED);
        }
        return new AcceptedForeignToken(foreign, tampered, accepted);
    }

    private Optional<SkipReason> unsuitable(AudienceServer server, ForeignToken foreign) {
        if (foreign.audiences().isEmpty()) {
            return Optional.of(OPAQUE);
        }
        List<String> audiences = foreign.audiences().get();
        if (new ServerAudience(server.resource(), URI.create(subject)).namedBy(audiences)) {
            return Optional.of(FOR_THIS_SERVER);
        }
        if (held.claims().isEmpty() && !ServerAudience.namesOnly(audiences, MadeUpResource.IDENTIFIER)) {
            return Optional.of(UNKNOWN_HELD_AUDIENCE);
        }
        return held.sharesAudienceWith(audiences) ? Optional.of(SHARED_AUDIENCE) : Optional.empty();
    }

    private List<AuditIssue> skipped(SkipReason reason) {
        new OAuthSkipLog(log, oauthHttp).notRun(subject, reason);
        return List.of();
    }
}
