package com.mcpscanner.checks.catalog.oauthtokenaudience;

import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.mcpscanner.checks.api.SkipReason;

import java.util.List;
import java.util.Optional;

record TokenVerdict(List<AuditIssue> issues, Optional<SkipReason> skipped, boolean endsTrial) implements Judgement {

    static TokenVerdict reported(AuditIssue issue) {
        return new TokenVerdict(List.of(issue), Optional.empty(), true);
    }

    static TokenVerdict tryNextSource(SkipReason reason) {
        return new TokenVerdict(List.of(), Optional.of(reason), false);
    }

    static TokenVerdict endTrial(SkipReason reason) {
        return new TokenVerdict(List.of(), Optional.of(reason), true);
    }
}
