package com.mcpscanner.scan;

public record ScanOutcome(int issues, boolean cancelled, int watchedPayloads, int alreadyReported) {

    public ScanOutcome(int issues, boolean cancelled, int watchedPayloads) {
        this(issues, cancelled, watchedPayloads, 0);
    }

    public ScanOutcome(int issues, boolean cancelled) {
        this(issues, cancelled, 0);
    }
}
