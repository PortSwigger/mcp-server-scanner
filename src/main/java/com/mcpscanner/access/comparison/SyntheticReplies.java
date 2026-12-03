package com.mcpscanner.access.comparison;

import com.mcpscanner.access.SyntheticCall;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.crossidentity.OperationReply;

import java.util.Map;
import java.util.Optional;

record SyntheticReplies(Map<String, SyntheticCall> calls, Outcomes outcomes) {

    OperationReply noCredential() {
        return noCredentialCall().map(SyntheticCall::reply).orElse(OperationReply.none());
    }

    Optional<SyntheticCall> noCredentialCall() {
        return call(Principal.ANONYMOUS_ID);
    }

    Optional<SyntheticCall> fakeTokenCall() {
        return call(Principal.FAKE_TOKEN_ID);
    }

    private Optional<SyntheticCall> call(String principalId) {
        return Optional.ofNullable(calls.get(principalId));
    }
}
