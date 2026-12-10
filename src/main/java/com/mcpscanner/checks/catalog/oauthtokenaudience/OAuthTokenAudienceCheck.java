package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.HttpService;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.mcpscanner.auth.AuthStrategy;
import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.CheckLog;
import com.mcpscanner.checks.api.HostCheck;
import com.mcpscanner.checks.api.NeedsHeldCredentials;
import com.mcpscanner.checks.api.RateLimitedProbing;
import com.mcpscanner.checks.api.SignedInConsent;
import com.mcpscanner.checks.api.SkipReason;
import com.mcpscanner.checks.shared.oauth.OAuthHttp;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.McpRequestDetector;
import com.mcpscanner.mcp.McpRequestKind;

import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;

public final class OAuthTokenAudienceCheck implements HostCheck, NeedsHeldCredentials {

    private static final SkipReason NO_BEARER = SkipReason.prerequisiteMissing("the scanner holds no bearer token");

    private final Supplier<AuthStrategy> authStrategy;
    private final McpEventLog eventLog;
    private final SignedInConsent consent;
    private final CheckLog log;
    private final RateLimitedProbing rateLimited;
    private final OAuthTokenAudienceIssues issues =
            new OAuthTokenAudienceIssues(OAuthTokenAudienceDescriptor.DESCRIPTOR);

    public OAuthTokenAudienceCheck(Supplier<AuthStrategy> authStrategy, McpEventLog eventLog) {
        this(authStrategy, eventLog, SignedInConsent.OPTED_OUT);
    }

    public OAuthTokenAudienceCheck(Supplier<AuthStrategy> authStrategy, McpEventLog eventLog,
                                   SignedInConsent consent) {
        this.authStrategy = authStrategy;
        this.consent = consent;
        this.eventLog = eventLog;
        this.log = new CheckLog(eventLog, OAuthTokenAudienceDescriptor.DESCRIPTOR.id());
        this.rateLimited = new RateLimitedProbing(log);
    }

    @Override
    public CheckDescriptor descriptor() {
        return OAuthTokenAudienceDescriptor.DESCRIPTOR;
    }

    @Override
    public boolean appliesTo(HttpRequestResponse hostBaseRequestResponse) {
        return McpRequestDetector.classify(hostBaseRequestResponse) != McpRequestKind.NOT_MCP
                && held(hostBaseRequestResponse.httpService()).isPresent();
    }

    @Override
    public String appliesOnlyTo() {
        return "MCP requests while the scanner holds a bearer token";
    }

    @Override
    public boolean holdsCredentialsFor(HttpService target) {
        return authStrategy.get().heldFor(target);
    }

    @Override
    public List<AuditIssue> audit(HttpRequestResponse hostBaseRequestResponse, Http http) {
        String subject = hostBaseRequestResponse.request().url();
        Optional<HeldBearer> held = held(hostBaseRequestResponse.httpService());
        if (held.isEmpty()) {
            log.notRun(subject, NO_BEARER);
            return List.of();
        }
        return rateLimited.run(subject, http, sends -> {
            OAuthHttp oauthHttp = new OAuthHttp(http);
            return new AudienceTrial(hostBaseRequestResponse, held.get(),
                    new TokenReplays(sends.probes(), hostBaseRequestResponse.request(), held.get(), authStrategy),
                    oauthHttp, new ForeignTokenSources(oauthHttp, consent, eventLog, log,
                    authStrategy.get().toward(hostBaseRequestResponse.httpService()).refreshGrantStore()),
                    log, issues).run();
        });
    }

    private Optional<HeldBearer> held(HttpService service) {
        return HeldBearer.of(authStrategy.get(), service);
    }

    @Override
    public int seedCallsPerRun() {
        return 0;
    }
}
