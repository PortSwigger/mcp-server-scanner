package com.mcpscanner.mcp.capability;

import com.fasterxml.jackson.databind.JsonNode;

public enum Capability {
    TOOLS("tools", null, Versions.FIRST),
    PROMPTS("prompts", null, Versions.FIRST),
    RESOURCES("resources", null, Versions.FIRST),
    RESOURCE_SUBSCRIPTION("resources", "subscribe", Versions.FIRST),
    COMPLETIONS("completions", null, "2025-03-26"),
    LOGGING("logging", null, Versions.FIRST);

    private final String key;
    private final String flag;
    private final String definedSince;

    Capability(String key, String flag, String definedSince) {
        this.key = key;
        this.flag = flag;
        this.definedSince = definedSince;
    }

    public boolean definedIn(String protocolVersion) {
        return protocolVersion == null || protocolVersion.compareTo(definedSince) >= 0;
    }

    public String label() {
        return flag == null ? key : key + "." + flag;
    }

    boolean advertisedIn(JsonNode capabilities) {
        JsonNode declared = capabilities.path(key);
        return flag == null
                ? !declared.isMissingNode() && !declared.isNull()
                : declared.path(flag).asBoolean(false) && declared.path(flag).isBoolean();
    }

    private static final class Versions {
        static final String FIRST = "2024-11-05";
    }
}
