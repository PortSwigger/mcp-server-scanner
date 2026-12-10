package com.mcpscanner.ui;

import com.mcpscanner.logging.McpEventLog.Level;

enum LogLevelFilter {
    ALL("All", Level.DEBUG),
    INFO("Info", Level.INFO),
    WARNINGS("Warnings", Level.WARN),
    ERRORS("Errors", Level.ERROR);

    private final String label;
    private final Level lowest;

    LogLevelFilter(String label, Level lowest) {
        this.label = label;
        this.lowest = lowest;
    }

    boolean accepts(Level candidate) {
        return candidate.compareTo(lowest) >= 0;
    }

    @Override
    public String toString() {
        return label;
    }
}
