package com.mcpscanner.ui.widgets;

import java.util.Arrays;
import java.util.Locale;
import java.util.stream.Collectors;

public final class TooltipText {

    private static final int READABLE_LINE_CHARACTERS = 70;
    private static final String LINE_BREAK = "\n";
    private static final String SWING_HTML_PREFIX = "<html";
    private static final String ZERO_WIDTH_SPACE = "\u200B";

    public String of(String text) {
        if (text == null || text.isBlank()) {
            return null;
        }
        return neverHtml(wrapped(text.replace("\r\n", LINE_BREAK).replace("\r", LINE_BREAK)));
    }

    private static String wrapped(String text) {
        return Arrays.stream(text.split(LINE_BREAK, -1))
                .flatMap(paragraph -> WordWrap.lines(paragraph, READABLE_LINE_CHARACTERS).stream())
                .collect(Collectors.joining(LINE_BREAK));
    }

    private static String neverHtml(String text) {
        return text.stripLeading().toLowerCase(Locale.ROOT).startsWith(SWING_HTML_PREFIX)
                ? ZERO_WIDTH_SPACE + text
                : text;
    }
}
