package com.mcpscanner.ui;

import com.mcpscanner.ui.widgets.UiStyle;

import javax.swing.JTextPane;
import javax.swing.text.BadLocationException;
import javax.swing.text.Position;
import javax.swing.text.SimpleAttributeSet;
import javax.swing.text.StyleConstants;
import javax.swing.text.StyledDocument;
import java.util.List;

final class HangingIndentLog extends JTextPane {

    record Line(Position start, int length) {}

    private final int hangingColumns;

    HangingIndentLog(int hangingColumns) {
        this.hangingColumns = hangingColumns;
        setEditorKit(new BreakAnywhereEditorKit());
        setEditable(false);
        UiStyle.monospaced(this);
    }

    List<Line> replaceAll(List<String> lines) {
        StyledDocument fresh = (StyledDocument) getEditorKit().createDefaultDocument();
        List<Line> shown = lines.stream().map(line -> append(fresh, line)).toList();
        setDocument(fresh);
        return shown;
    }

    Line appendLine(String line) {
        return append(getStyledDocument(), line);
    }

    void remove(Line line) {
        try {
            getDocument().remove(line.start().getOffset(), line.length());
        } catch (BadLocationException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    @Override
    public boolean getScrollableTracksViewportWidth() {
        return true;
    }

    private Line append(StyledDocument document, String text) {
        try {
            int start = document.getLength();
            document.insertString(start, text, null);
            hang(document, start, text.length());
            return new Line(document.createPosition(start), text.length());
        } catch (BadLocationException impossible) {
            throw new IllegalStateException(impossible);
        }
    }

    private void hang(StyledDocument document, int start, int length) {
        float indent = getFontMetrics(getFont()).charWidth('0') * (float) hangingColumns;
        SimpleAttributeSet paragraph = new SimpleAttributeSet();
        StyleConstants.setLeftIndent(paragraph, indent);
        StyleConstants.setFirstLineIndent(paragraph, -indent);
        document.setParagraphAttributes(start, length, paragraph, false);
    }
}
