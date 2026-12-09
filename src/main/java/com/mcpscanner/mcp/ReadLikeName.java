package com.mcpscanner.mcp;

import java.util.List;
import java.util.Set;

final class ReadLikeName {

    private static final Set<String> READ_VERBS = Set.of("get", "list", "search", "read", "fetch", "find",
            "describe", "show", "view", "query", "count", "lookup");

    private ReadLikeName() {
    }

    static boolean matches(String name) {
        List<String> tokens = NameTokens.of(name);
        return !tokens.isEmpty() && readVerbAtAnEnd(tokens) && !WriteLikeName.matches(name)
                && !hasNonAsciiLetter(name);
    }

    private static boolean hasNonAsciiLetter(String name) {
        return name.codePoints().anyMatch(character -> character > 0x7F && Character.isLetter(character));
    }

    private static boolean readVerbAtAnEnd(List<String> tokens) {
        return READ_VERBS.contains(tokens.get(0)) || READ_VERBS.contains(tokens.get(tokens.size() - 1));
    }
}
