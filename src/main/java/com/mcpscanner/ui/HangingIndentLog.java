package com.mcpscanner.ui;

import com.mcpscanner.ui.LogSelection.Mark;
import com.mcpscanner.ui.LogSelection.Span;
import com.mcpscanner.ui.WrappedLines.Line;
import com.mcpscanner.ui.widgets.UiStyle;

import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.JComponent;
import javax.swing.JScrollPane;
import javax.swing.JViewport;
import javax.swing.KeyStroke;
import javax.swing.Scrollable;
import javax.swing.SwingConstants;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import java.awt.Color;
import java.awt.Container;
import java.awt.Cursor;
import java.awt.Dimension;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Insets;
import java.awt.Point;
import java.awt.Rectangle;
import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;
import java.awt.event.ActionEvent;
import java.awt.event.InputEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.List;
import java.util.Map;
import java.util.Optional;

final class HangingIndentLog extends JComponent implements Scrollable {

    private final int hangingColumns;
    private final WrappedLines lines;
    private final LogSelection selection;

    HangingIndentLog(int hangingColumns) {
        this.hangingColumns = hangingColumns;
        this.lines = new WrappedLines(hangingColumns);
        this.selection = new LogSelection(lines);
        setOpaque(true);
        setFocusable(true);
        setAutoscrolls(true);
        setBorder(BorderFactory.createEmptyBorder(3, 3, 3, 3));
        setCursor(Cursor.getPredefinedCursor(Cursor.TEXT_CURSOR));
        updateUI();
        listenToTheMouse();
        bindKeys();
    }

    @Override
    public void updateUI() {
        super.updateUI();
        setBackground(UIManager.getColor("TextPane.background"));
        setForeground(UIManager.getColor("TextPane.foreground"));
        UiStyle.monospaced(this);
    }

    List<Line> replaceAll(List<String> texts) {
        selection.clear();
        List<Line> shown = lines.replaceAll(texts);
        changed();
        return shown;
    }

    Line appendLine(String text) {
        Line line = lines.append(text);
        changed();
        return line;
    }

    void removeAll(List<Line> gone) {
        lines.removeAll(gone);
        selection.forgetRemovedLines();
        changed();
    }

    String getText() {
        return lines.text();
    }

    String getSelectedText() {
        return selection.text();
    }

    void selectAll() {
        selection.selectAll();
        repaint();
    }

    void copyAll() {
        toClipboard(getText());
    }

    void scrollToEnd() {
        Optional.ofNullable(SwingUtilities.getAncestorOfClass(JScrollPane.class, this)).ifPresent(Container::validate);
        scrollRectToVisible(new Rectangle(0, getHeight() - 1, 1, 1));
    }

    Rectangle boundsOf(int index, int offset) {
        wrapTo(getWidth());
        Line line = lines.get(index);
        int row = 0;
        while (row + 1 < line.rowCount() && line.rowStart(row + 1) <= offset) {
            row++;
        }
        int x = rowLeft(row) + (offset - line.rowStart(row)) * charWidth();
        return new Rectangle(x, getInsets().top + (lines.firstRowOf(index) + row) * rowHeight(), charWidth(),
                rowHeight());
    }

    @Override
    public Dimension getPreferredSize() {
        wrapTo(wrapWidth());
        Insets insets = getInsets();
        return new Dimension(wrapWidth(), insets.top + insets.bottom + lines.totalRows() * rowHeight());
    }

    @Override
    public Dimension getPreferredScrollableViewportSize() {
        return getPreferredSize();
    }

    @Override
    public int getScrollableUnitIncrement(Rectangle visible, int orientation, int direction) {
        return rowHeight();
    }

    @Override
    public int getScrollableBlockIncrement(Rectangle visible, int orientation, int direction) {
        return orientation == SwingConstants.VERTICAL ? visible.height : visible.width;
    }

    @Override
    public boolean getScrollableTracksViewportWidth() {
        return true;
    }

    @Override
    public boolean getScrollableTracksViewportHeight() {
        return getParent() instanceof JViewport viewport && viewport.getHeight() > getPreferredSize().height;
    }

    @Override
    protected void paintComponent(Graphics graphics) {
        Graphics2D g = (Graphics2D) graphics.create();
        try {
            Rectangle clip = Optional.ofNullable(g.getClipBounds()).orElse(new Rectangle(getSize()));
            g.setColor(getBackground());
            g.fill(clip);
            Optional.ofNullable((Map<?, ?>) Toolkit.getDefaultToolkit().getDesktopProperty("awt.font.desktophints"))
                    .ifPresent(g::addRenderingHints);
            wrapTo(getWidth());
            paintRows(g, clip);
        } finally {
            g.dispose();
        }
    }

    private void paintRows(Graphics2D g, Rectangle clip) {
        if (lines.size() == 0) {
            return;
        }
        int top = getInsets().top;
        int firstRow = Math.max(0, (clip.y - top) / rowHeight());
        int lastRow = Math.min(lines.totalRows() - 1, (clip.y + clip.height - top) / rowHeight());
        for (int index = lines.lineAtRow(firstRow); index < lines.size()
                && lines.firstRowOf(index) <= lastRow; index++) {
            paintLine(g, index);
        }
    }

    private void paintLine(Graphics2D g, int index) {
        Line line = lines.get(index);
        Optional<Span> selected = selection.spanOn(index);
        for (int row = 0; row < line.rowCount(); row++) {
            int y = getInsets().top + (lines.firstRowOf(index) + row) * rowHeight();
            String text = line.shown().substring(line.rowStart(row), line.rowEnd(row));
            g.setColor(getForeground());
            g.drawString(text, rowLeft(row), y + fontMetrics().getAscent());
            int finalRow = row;
            selected.map(span -> highlight(line, finalRow, span, y)).ifPresent(area -> paintSelected(g, area,
                    text, rowLeft(finalRow), y));
        }
    }

    private Rectangle highlight(Line line, int row, Span span, int y) {
        int start = line.rowStart(row);
        int end = line.rowEnd(row);
        int from = Math.max(span.from(), start);
        boolean pastRow = span.to() > end && row == line.rowCount() - 1;
        int to = Math.min(span.to(), end) + (pastRow ? 1 : 0);
        return to > from ? new Rectangle(rowLeft(row) + (from - start) * charWidth(), y,
                (to - from) * charWidth(), rowHeight()) : null;
    }

    private void paintSelected(Graphics2D g, Rectangle area, String text, int x, int y) {
        Graphics2D selected = (Graphics2D) g.create();
        try {
            selected.clip(area);
            selected.setColor(selectionColor("TextPane.selectionBackground", Color.LIGHT_GRAY));
            selected.fill(area);
            selected.setColor(selectionColor("TextPane.selectionForeground", getForeground()));
            selected.drawString(text, x, y + fontMetrics().getAscent());
        } finally {
            selected.dispose();
        }
    }

    private static Color selectionColor(String key, Color fallback) {
        return Optional.ofNullable(UIManager.getColor(key)).orElse(fallback);
    }

    private Optional<Mark> markAt(Point point) {
        if (lines.size() == 0) {
            return Optional.empty();
        }
        int row = (point.y - getInsets().top) / rowHeight();
        if (point.y < getInsets().top) {
            return Optional.of(new Mark(lines.get(0), 0));
        }
        if (row >= lines.totalRows()) {
            Line last = lines.get(lines.size() - 1);
            return Optional.of(new Mark(last, last.text().length()));
        }
        int index = lines.lineAtRow(row);
        Line line = lines.get(index);
        int lineRow = row - lines.firstRowOf(index);
        int column = Math.round((point.x - rowLeft(lineRow)) / (float) charWidth());
        int offset = Math.max(line.rowStart(lineRow), Math.min(line.rowStart(lineRow) + column,
                line.rowEnd(lineRow)));
        return Optional.of(new Mark(line, offset));
    }

    private void listenToTheMouse() {
        MouseAdapter mouse = new MouseAdapter() {
            @Override
            public void mousePressed(MouseEvent event) {
                requestFocusInWindow();
                markAt(event.getPoint()).ifPresent(mark -> {
                    if (event.isShiftDown()) {
                        selection.extendTo(mark);
                    } else {
                        selection.start(mark);
                    }
                });
                repaint();
            }

            @Override
            public void mouseDragged(MouseEvent event) {
                markAt(event.getPoint()).ifPresent(selection::extendTo);
                scrollRectToVisible(new Rectangle(event.getX(), event.getY(), 1, 1));
                repaint();
            }
        };
        addMouseListener(mouse);
        addMouseMotionListener(mouse);
    }

    private void bindKeys() {
        bind(KeyEvent.VK_C, "copy-selection", () -> toClipboard(getSelectedText()));
        bind(KeyEvent.VK_A, "select-all", this::selectAll);
    }

    private void bind(int key, String name, Runnable action) {
        getInputMap().put(KeyStroke.getKeyStroke(key, InputEvent.META_DOWN_MASK), name);
        getInputMap().put(KeyStroke.getKeyStroke(key, InputEvent.CTRL_DOWN_MASK), name);
        getActionMap().put(name, new AbstractAction(name) {
            @Override
            public void actionPerformed(ActionEvent event) {
                action.run();
            }
        });
    }

    private static void toClipboard(String text) {
        StringSelection contents = new StringSelection(text);
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(contents, contents);
    }

    private void changed() {
        revalidate();
        repaint();
    }

    private void wrapTo(int width) {
        Insets insets = getInsets();
        int usable = width - insets.left - insets.right;
        lines.rewrap(usable <= 0 ? 0 : Math.max(hangingColumns + 1, usable / charWidth()));
    }

    private int wrapWidth() {
        return getParent() instanceof JViewport viewport ? viewport.getWidth() : getWidth();
    }

    private int rowLeft(int row) {
        return getInsets().left + (row == 0 ? 0 : hangingColumns * charWidth());
    }

    private FontMetrics fontMetrics() {
        return getFontMetrics(getFont());
    }

    private int charWidth() {
        return Math.max(1, fontMetrics().charWidth('0'));
    }

    private int rowHeight() {
        return Math.max(1, fontMetrics().getHeight());
    }
}
