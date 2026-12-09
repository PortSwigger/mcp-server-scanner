package com.mcpscanner.ui.widgets;

import java.awt.FontMetrics;

public final class MiddleEllipsis {

    public static final String ELLIPSIS = "…";
    private static final double TAIL_SHARE = 0.45;

    private MiddleEllipsis() {
    }

    public static String fit(String text, FontMetrics metrics, int width) {
        if (metrics.stringWidth(text) <= width) {
            return text;
        }
        int tailStart = text.length();
        while (tailStart > 0 && metrics.stringWidth(text.substring(tailStart - 1)) <= width * TAIL_SHARE) {
            tailStart--;
        }
        String tail = text.substring(tailStart);
        int headEnd = tailStart;
        while (headEnd > 0 && metrics.stringWidth(text.substring(0, headEnd) + ELLIPSIS + tail) > width) {
            headEnd--;
        }
        return text.substring(0, headEnd) + ELLIPSIS + tail;
    }
}
