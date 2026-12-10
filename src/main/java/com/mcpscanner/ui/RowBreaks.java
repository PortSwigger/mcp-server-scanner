package com.mcpscanner.ui;

import java.util.Arrays;

final class RowBreaks {

    private RowBreaks() {
    }

    static int[] of(String text, int columns, int hangingColumns) {
        int[] bounds = new int[8];
        int rows = 0;
        int start = 0;
        do {
            int width = rows == 0 ? columns : Math.max(1, columns - hangingColumns);
            int end = endOfRow(text, start, width);
            if (bounds.length < 2 * rows + 2) {
                bounds = Arrays.copyOf(bounds, bounds.length * 2);
            }
            bounds[2 * rows] = start;
            bounds[2 * rows + 1] = end;
            rows++;
            start = nextRowStart(text, end);
        } while (start < text.length());
        return Arrays.copyOf(bounds, 2 * rows);
    }

    private static int endOfRow(String text, int start, int width) {
        int newline = text.indexOf('\n', start);
        int hardEnd = newline < 0 ? text.length() : newline;
        if (hardEnd - start <= width) {
            return hardEnd;
        }
        int space = text.lastIndexOf(' ', start + width);
        return space > start ? space + 1 : start + width;
    }

    private static int nextRowStart(String text, int end) {
        return end < text.length() && text.charAt(end) == '\n' ? end + 1 : end;
    }
}
