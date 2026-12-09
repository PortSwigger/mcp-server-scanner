package com.mcpscanner.access;

import com.mcpscanner.checks.api.Principal;

import java.util.List;

public enum AccessResult {
    ISSUE("Issue", true),
    POSSIBLE_LEAK("Possible leak", true),
    ALLOWED("Allowed?", true),
    AS_EXPECTED("As expected", false),
    NOT_CHECKED("Not checked", false);

    private final String label;
    private final boolean problem;

    AccessResult(String label, boolean problem) {
        this.label = label;
        this.problem = problem;
    }

    static AccessResult of(AccessRow row, List<Principal> principals) {
        if (row.reported()) {
            return ISSUE;
        }
        if (row.possibleFindings() > 0) {
            return POSSIBLE_LEAK;
        }
        if (row.unconfirmedSameResult(principals) || row.unconfirmedSyntheticSameResult()) {
            return ALLOWED;
        }
        return row.checked() ? AS_EXPECTED : NOT_CHECKED;
    }

    public String label() {
        return label;
    }

    public boolean problem() {
        return problem;
    }
}
