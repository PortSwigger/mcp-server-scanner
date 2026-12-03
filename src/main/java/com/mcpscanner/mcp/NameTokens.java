package com.mcpscanner.mcp;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.regex.Pattern;

public final class NameTokens {

    private static final Pattern BOUNDARY = Pattern.compile("[^A-Za-z0-9]+"
            + "|(?<=[a-z])(?=[A-Z])"
            + "|(?<=[A-Z])(?=[A-Z][a-z])"
            + "|(?<=[A-Za-z])(?=[0-9])"
            + "|(?<=[0-9])(?=[A-Za-z])");

    private NameTokens() {
    }

    public static List<String> of(String name) {
        return Arrays.stream(BOUNDARY.split(name))
                .filter(token -> !token.isEmpty())
                .map(token -> token.toLowerCase(Locale.ROOT))
                .toList();
    }
}
