package com.mcpscanner.mcp;

import java.util.List;

public enum SsrfProbeSchemes {
    BOTH("HTTP and HTTPS", List.of("http", "https")),
    HTTP_ONLY("HTTP only", List.of("http")),
    HTTPS_ONLY("HTTPS only", List.of("https"));

    private final String label;
    private final List<String> schemes;

    SsrfProbeSchemes(String label, List<String> schemes) {
        this.label = label;
        this.schemes = schemes;
    }

    public List<String> schemes() {
        return schemes;
    }

    @Override
    public String toString() {
        return label;
    }
}
