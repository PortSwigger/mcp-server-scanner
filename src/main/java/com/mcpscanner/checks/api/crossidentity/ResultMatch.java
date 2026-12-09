package com.mcpscanner.checks.api.crossidentity;

public enum ResultMatch {
    SAME,
    SAME_IGNORING_CHANGING_FIELDS,
    SIMILAR,
    DIFFERENT;

    public boolean same() {
        return this == SAME || this == SAME_IGNORING_CHANGING_FIELDS;
    }
}
