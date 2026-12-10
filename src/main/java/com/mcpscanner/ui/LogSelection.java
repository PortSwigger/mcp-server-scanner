package com.mcpscanner.ui;

import com.mcpscanner.ui.WrappedLines.Line;

import java.util.Comparator;
import java.util.Optional;
import java.util.stream.Stream;

final class LogSelection {

    record Mark(Line line, int offset) {}

    record Span(int from, int to) {}

    private final WrappedLines lines;
    private Mark anchor;
    private Mark caret;

    LogSelection(WrappedLines lines) {
        this.lines = lines;
    }

    void start(Mark mark) {
        anchor = mark;
        caret = mark;
    }

    void extendTo(Mark mark) {
        anchor = Optional.ofNullable(anchor).orElse(mark);
        caret = mark;
    }

    void selectAll() {
        if (lines.size() == 0) {
            clear();
            return;
        }
        Line last = lines.get(lines.size() - 1);
        start(new Mark(lines.get(0), 0));
        extendTo(new Mark(last, last.text().length()));
    }

    void clear() {
        anchor = null;
        caret = null;
    }

    void forgetRemovedLines() {
        if (anchor != null && (lines.indexOf(anchor.line()) < 0 || lines.indexOf(caret.line()) < 0)) {
            clear();
        }
    }

    Optional<Span> spanOn(int index) {
        if (isEmpty()) {
            return Optional.empty();
        }
        Mark first = first();
        Mark last = last();
        int firstIndex = lines.indexOf(first.line());
        int lastIndex = lines.indexOf(last.line());
        if (index < firstIndex || index > lastIndex) {
            return Optional.empty();
        }
        int from = index == firstIndex ? first.offset() : 0;
        int to = index == lastIndex ? last.offset() : lines.get(index).text().length();
        return Optional.of(new Span(from, to));
    }

    String text() {
        if (isEmpty()) {
            return "";
        }
        StringBuilder text = new StringBuilder();
        for (int index = lines.indexOf(first().line()); index <= lines.indexOf(last().line()); index++) {
            Span span = spanOn(index).orElseThrow();
            text.append(lines.get(index).text(), span.from(), span.to());
        }
        return text.toString();
    }

    private boolean isEmpty() {
        return anchor == null || anchor.equals(caret);
    }

    private Mark first() {
        return Stream.of(anchor, caret).min(order()).orElseThrow();
    }

    private Mark last() {
        return Stream.of(anchor, caret).max(order()).orElseThrow();
    }

    private Comparator<Mark> order() {
        return Comparator.<Mark>comparingInt(mark -> lines.indexOf(mark.line())).thenComparingInt(Mark::offset);
    }
}
