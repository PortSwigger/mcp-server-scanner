package com.mcpscanner.checks.catalog.oauthrefreshgrant;

record ExtraScope(String name, boolean advertised) {

    static final ExtraScope UNADVERTISED = new ExtraScope("mcp-scanner-unadvertised-scope", false);

    static ExtraScope advertisedAs(String name) {
        return new ExtraScope(name, true);
    }
}
