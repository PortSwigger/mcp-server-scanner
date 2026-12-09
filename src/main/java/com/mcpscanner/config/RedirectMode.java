package com.mcpscanner.config;

public enum RedirectMode {
    METHOD_PRESERVING_SAME_ORIGIN("Same origin, 307/308 only",
            "Follows only 307 and 308 redirects within the same origin, which keep the method and body."),
    SAME_ORIGIN("Same origin, any status", "Follows any redirect within the same origin."),
    ALWAYS("Always (risky)", "Follows redirects to any origin, which can send your credentials to another site.");

    private final String label;
    private final String description;

    RedirectMode(String label, String description) {
        this.label = label;
        this.description = description;
    }

    public String description() {
        return description;
    }

    @Override
    public String toString() {
        return label;
    }
}
