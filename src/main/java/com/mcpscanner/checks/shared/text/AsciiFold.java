package com.mcpscanner.checks.shared.text;

final class AsciiFold {

    private static final char OUTSIDE_ASCII = '\0';
    private static final char LAST_ASCII = 0x7F;

    private AsciiFold() {}

    static String lowerCase(String text) {
        char[] folded = text.toCharArray();
        for (int at = 0; at < folded.length; at++) {
            char character = folded[at];
            if (character >= 'A' && character <= 'Z') {
                folded[at] = (char) (character + ('a' - 'A'));
            } else if (character > LAST_ASCII) {
                folded[at] = OUTSIDE_ASCII;
            }
        }
        return new String(folded);
    }
}
