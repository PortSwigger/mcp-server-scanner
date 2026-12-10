package com.mcpscanner.checks.catalog.downstreamrouteescape;

import java.util.Set;

final class PathPunctuation {

    private static final char PLACEHOLDER = '•';
    private static final Set<String> ENCODED_SEPARATORS = Set.of("%2e", "%2E", "%2f", "%2F", "%5c", "%5C");
    private static final int ENCODED_LENGTH = 3;

    String collapse(String text, String placeholder) {
        StringBuilder collapsed = new StringBuilder(text.length());
        int copied = 0;
        int at = 0;
        while (at < text.length()) {
            int run = runLength(text, at);
            if (run == 0) {
                at++;
            } else {
                collapsed.append(text, copied, at).append(placeholder);
                at += run;
                copied = at;
            }
        }
        return collapsed.append(text, copied, text.length()).toString();
    }

    private static int runLength(String text, int start) {
        int end = start;
        for (int unit = unitLength(text, end); unit > 0; unit = unitLength(text, end)) {
            end += unit;
        }
        return end - start;
    }

    private static int unitLength(String text, int at) {
        if (at >= text.length()) {
            return 0;
        }
        char character = text.charAt(at);
        if (character == '.' || character == '/' || character == '\\' || character == PLACEHOLDER) {
            return 1;
        }
        boolean encoded = character == '%' && at + ENCODED_LENGTH <= text.length()
                && ENCODED_SEPARATORS.contains(text.substring(at, at + ENCODED_LENGTH));
        return encoded ? ENCODED_LENGTH : 0;
    }
}
