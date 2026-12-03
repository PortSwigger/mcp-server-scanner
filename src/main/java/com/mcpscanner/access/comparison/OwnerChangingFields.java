package com.mcpscanner.access.comparison;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.checks.api.crossidentity.ChangingFields;
import com.mcpscanner.checks.api.crossidentity.DecisionLog;
import com.mcpscanner.checks.api.crossidentity.OperationReply;
import com.mcpscanner.checks.api.crossidentity.OperationSeed;
import com.mcpscanner.checks.api.crossidentity.ResultComparison;

final class OwnerChangingFields {

    private final ComparisonContext context;
    private final DecisionLog log;

    OwnerChangingFields(ComparisonContext context, DecisionLog log) {
        this.context = context;
        this.log = log;
    }

    OperationReply baseline(OperationSeed seed, HttpRequestResponse ownerExchange) {
        OperationReply owner = OperationReply.of(ownerExchange);
        if (owner.substantive() && !ResultComparison.tolerant(owner.result())) {
            log.record("tolerant_comparison:result_too_large");
            return owner;
        }
        if (!owner.substantive() || !context.ports().replays().replaysReadOnly(seed.item())) {
            return owner;
        }
        return owner.ignoring(ChangingFields.learnedOnDemand(() -> learn(owner)));
    }

    private ChangingFields learn(OperationReply owner) {
        OperationReply again = context.transport().reply(owner.exchange().request());
        if (!again.success()) {
            log.record("changing_fields:owner_repeat_failed");
            return ChangingFields.NONE;
        }
        ChangingFields changing = ChangingFields.between(owner.result(), again.result());
        log.record(changing.ignoresAny() ? "changing_fields:learned" : "changing_fields:none");
        return changing;
    }
}
