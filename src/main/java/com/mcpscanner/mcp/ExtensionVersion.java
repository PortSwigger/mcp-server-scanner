package com.mcpscanner.mcp;

public final class ExtensionVersion {

    private static final String UNPACKAGED = "unknown";

    public static final String CURRENT = resolve(ExtensionVersion.class.getPackage().getImplementationVersion());

    private ExtensionVersion() {
    }

    static String resolve(String packaged) {
        return (packaged != null && !packaged.isBlank()) ? packaged : UNPACKAGED;
    }
}
