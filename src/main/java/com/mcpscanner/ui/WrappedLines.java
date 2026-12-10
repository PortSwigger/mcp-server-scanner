package com.mcpscanner.ui;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

final class WrappedLines {

    static final class Line {

        private final String text;
        private final String shown;
        private int[] rows = {0, 0};

        Line(String text) {
            this.text = text;
            this.shown = withoutTerminator(text);
        }

        String text() {
            return text;
        }

        String shown() {
            return shown;
        }

        private static String withoutTerminator(String text) {
            int end = text.endsWith("\n") ? text.length() - 1 : text.length();
            return text.substring(0, end > 0 && text.charAt(end - 1) == '\r' ? end - 1 : end);
        }

        int rowCount() {
            return rows.length / 2;
        }

        int rowStart(int row) {
            return rows[2 * row];
        }

        int rowEnd(int row) {
            return rows[2 * row + 1];
        }

        void wrap(int columns, int hangingColumns) {
            rows = columns <= 0 ? new int[] {0, shown.length()} : RowBreaks.of(shown, columns, hangingColumns);
        }
    }

    private final int hangingColumns;
    private final List<Line> lines = new ArrayList<>();
    private final Map<Line, Integer> indexes = new IdentityHashMap<>();
    private int[] firstRows = new int[1];
    private int columns;

    WrappedLines(int hangingColumns) {
        this.hangingColumns = hangingColumns;
    }

    List<Line> replaceAll(List<String> texts) {
        lines.clear();
        List<Line> added = texts.stream().map(this::wrapped).toList();
        lines.addAll(added);
        reindex();
        return added;
    }

    Line append(String text) {
        Line line = wrapped(text);
        lines.add(line);
        indexes.put(line, lines.size() - 1);
        firstRows = Arrays.copyOf(firstRows, lines.size() + 1);
        firstRows[lines.size()] = firstRows[lines.size() - 1] + line.rowCount();
        return line;
    }

    void removeAll(Collection<Line> gone) {
        if (gone.isEmpty()) {
            return;
        }
        Set<Line> removed = Collections.newSetFromMap(new IdentityHashMap<>());
        removed.addAll(gone);
        lines.removeIf(removed::contains);
        reindex();
    }

    void rewrap(int newColumns) {
        if (newColumns != columns) {
            columns = newColumns;
            lines.forEach(line -> line.wrap(columns, hangingColumns));
            reindex();
        }
    }

    int size() {
        return lines.size();
    }

    Line get(int index) {
        return lines.get(index);
    }

    int indexOf(Line line) {
        return indexes.getOrDefault(line, -1);
    }

    int totalRows() {
        return firstRows[lines.size()];
    }

    int firstRowOf(int index) {
        return firstRows[index];
    }

    int lineAtRow(int row) {
        int found = Arrays.binarySearch(firstRows, 0, lines.size() + 1, row);
        int index = found >= 0 ? found : -found - 2;
        return Math.max(0, Math.min(index, lines.size() - 1));
    }

    String text() {
        return lines.stream().map(Line::text).collect(Collectors.joining());
    }

    private Line wrapped(String text) {
        Line line = new Line(text);
        line.wrap(columns, hangingColumns);
        return line;
    }

    private void reindex() {
        indexes.clear();
        firstRows = new int[lines.size() + 1];
        for (int index = 0; index < lines.size(); index++) {
            indexes.put(lines.get(index), index);
            firstRows[index + 1] = firstRows[index] + lines.get(index).rowCount();
        }
    }
}
