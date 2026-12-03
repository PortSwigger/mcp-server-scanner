package com.mcpscanner.access.comparison;

import burp.api.montoya.scanner.audit.issues.AuditIssue;

import java.util.ArrayList;
import java.util.List;

final class FailOpenGroup {

    private final FailOpenCaller caller;
    private final List<FailedItem> failed = new ArrayList<>();
    private int compared;

    FailOpenGroup(FailOpenCaller caller) {
        this.caller = caller;
    }

    void compared() {
        compared++;
    }

    void failed(FailedItem item) {
        failed.add(item);
    }

    List<AuditIssue> issues(AccessIssues perItem) {
        if (RollupThreshold.rollsUp(failed.size(), compared)) {
            return List.of(new ServerFailOpenIssue(caller, failed, compared).render());
        }
        return failed.stream().map(item -> perItem.render(item.seed(), item.finding())).toList();
    }
}
