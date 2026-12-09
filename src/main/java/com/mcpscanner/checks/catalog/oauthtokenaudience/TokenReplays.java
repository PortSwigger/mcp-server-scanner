package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.http.Http;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.auth.AuthStrategy;
import com.mcpscanner.checks.shared.auth.CredentialSubstitution;
import com.mcpscanner.checks.shared.auth.ToolsListProbe;
import com.mcpscanner.checks.shared.auth.oracle.BaselineEquivalenceOracle;
import com.mcpscanner.checks.shared.auth.oracle.OracleEvidence;

import java.util.function.Supplier;

final class TokenReplays {

    static final String MALFORMED_TOKEN = "mcp-scanner-invalid-token";

    private final Http http;
    private final HttpRequest seed;
    private final HeldBearer held;
    private final CredentialSubstitution credentials;
    private final BaselineEquivalenceOracle oracle = BaselineEquivalenceOracle.defaultOracle();
    private final ToolsListProbe toolsList = new ToolsListProbe(9_300);
    private Step<ReplayBaseline> baseline;

    TokenReplays(Http http, HttpRequest seed, HeldBearer held, Supplier<AuthStrategy> authStrategy) {
        this.http = http;
        this.seed = seed;
        this.held = held;
        this.credentials = new CredentialSubstitution(authStrategy);
    }

    Step<ReplayBaseline> baseline() {
        if (baseline == null) {
            baseline = replayedBaseline();
        }
        return baseline;
    }

    private Step<ReplayBaseline> replayedBaseline() {
        ReplayBaseline replayed = new ReplayBaseline(bearer(held.token()), send(credentials.anonymous(seed)),
                bearer(MALFORMED_TOKEN));
        if (!oracle.successful(replayed.held())) {
            return Step.notApplicable("no baseline: the held token's tools/list replay did not succeed");
        }
        if (!replayed.refusalControls().stream().allMatch(oracle::refused)) {
            return Step.notApplicable("no baseline: the server did not refuse a call without a token and with a "
                    + "malformed token");
        }
        return Step.reached(replayed);
    }

    HttpRequestResponse bearer(String token) {
        return send(credentials.bearer(seed, token));
    }

    boolean acceptedLike(ReplayBaseline baseline, HttpRequestResponse candidate) {
        return oracle.judge(new OracleEvidence(baseline.held(), baseline.refusalControls(), candidate)).isHit();
    }

    boolean refused(HttpRequestResponse exchange) {
        return oracle.refused(exchange);
    }

    private HttpRequestResponse send(HttpRequest request) {
        return http.sendRequest(toolsList.on(request));
    }
}
