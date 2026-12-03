package com.mcpscanner.access.comparison;

import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.mcpscanner.checks.api.crossidentity.OperationSeed;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

final class FailOpenRollup {

    private final AccessIssues perItem;
    private final Map<ServerCaller, FailOpenGroup> groups = new LinkedHashMap<>();

    FailOpenRollup(AccessIssues perItem) {
        this.perItem = perItem;
    }

    synchronized void record(OperationSeed seed, List<FailOpenTrial> trials) {
        trials.forEach(trial -> record(seed, trial));
    }

    synchronized List<AuditIssue> issues() {
        return groups.values().stream().flatMap(group -> group.issues(perItem).stream()).toList();
    }

    private void record(OperationSeed seed, FailOpenTrial trial) {
        FailOpenGroup group = groups.computeIfAbsent(ServerCaller.of(seed, trial.caller()),
                key -> new FailOpenGroup(trial.caller()));
        group.compared();
        trial.finding().ifPresent(finding -> group.failed(new FailedItem(seed, finding)));
    }
}
