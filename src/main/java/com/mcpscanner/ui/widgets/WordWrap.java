package com.mcpscanner.ui.widgets;

import java.util.ArrayList;
import java.util.List;

final class WordWrap {

    private final int lineCharacters;
    private final List<String> lines = new ArrayList<>();
    private final StringBuilder line = new StringBuilder();

    private WordWrap(int lineCharacters) {
        this.lineCharacters = lineCharacters;
    }

    static List<String> lines(String paragraph, int lineCharacters) {
        if (paragraph.length() <= lineCharacters) {
            return List.of(paragraph);
        }
        if (paragraph.isBlank()) {
            return List.of("");
        }
        WordWrap wrap = new WordWrap(lineCharacters);
        for (String word : paragraph.trim().split(" +")) {
            wrap.add(word);
        }
        return wrap.finish();
    }

    private void add(String word) {
        if (word.length() > lineCharacters) {
            addSplit(word);
        } else if (!fits(word)) {
            startLine(word);
        } else {
            append(word);
        }
    }

    private void addSplit(String word) {
        flush();
        int start = 0;
        while (word.length() - start > lineCharacters) {
            int end = wholeCharacterEnd(word, start + lineCharacters);
            lines.add(word.substring(start, end));
            start = end;
        }
        line.append(word, start, word.length());
    }

    private static int wholeCharacterEnd(String word, int end) {
        return Character.isHighSurrogate(word.charAt(end - 1)) ? end - 1 : end;
    }

    private boolean fits(String word) {
        return line.isEmpty() || line.length() + 1 + word.length() <= lineCharacters;
    }

    private void startLine(String word) {
        flush();
        line.append(word);
    }

    private void append(String word) {
        if (!line.isEmpty()) {
            line.append(' ');
        }
        line.append(word);
    }

    private void flush() {
        if (!line.isEmpty()) {
            lines.add(line.toString());
            line.setLength(0);
        }
    }

    private List<String> finish() {
        flush();
        return lines;
    }
}
