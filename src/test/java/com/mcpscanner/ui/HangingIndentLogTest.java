package com.mcpscanner.ui;

import org.junit.jupiter.api.Test;

import javax.swing.JScrollPane;
import javax.swing.SwingUtilities;
import java.awt.Rectangle;
import java.awt.event.InputEvent;
import java.awt.event.MouseEvent;
import java.util.List;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;

class HangingIndentLogTest {

    private static final String PREFIX = "10:07:04  WARN   ";
    private static final String MESSAGE = "PRM fetch failed for ";
    private static final String URL = "https://example.test/.well-known/oauth-protected-resource/"
            + "a".repeat(200);

    @Test
    void anUnbrokenUrlWrapsWithinTheViewportInsteadOfWideningThePane() throws Exception {
        AtomicReference<String> failure = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            HangingIndentLog log = new HangingIndentLog(PREFIX.length());
            JScrollPane scroll = new JScrollPane(log);
            log.replaceAll(List.of(PREFIX + MESSAGE + URL + "\n"));
            layOut(scroll, 300);

            if (log.getWidth() > scroll.getViewport().getWidth()) {
                failure.set("pane wider than viewport: " + log.getWidth());
            } else if (scroll.getHorizontalScrollBar().isVisible()) {
                failure.set("horizontal scrollbar shown");
            } else if (!wraps(log, (PREFIX + MESSAGE).length())) {
                failure.set("url not wrapped");
            }
        });
        assertThat(failure.get()).isNull();
    }

    @Test
    void reWrapsWhenTheViewportGrows() throws Exception {
        AtomicReference<int[]> heights = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            HangingIndentLog log = new HangingIndentLog(PREFIX.length());
            JScrollPane scroll = new JScrollPane(log);
            log.replaceAll(List.of(PREFIX + URL + "\n"));
            layOut(scroll, 300);
            int narrow = log.getPreferredSize().height;
            layOut(scroll, 3000);
            heights.set(new int[] {narrow, log.getPreferredSize().height});
        });
        assertThat(heights.get()[1]).isLessThan(heights.get()[0]);
    }

    @Test
    void removingLinesKeepsTheRest() throws Exception {
        AtomicReference<String> text = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            HangingIndentLog log = new HangingIndentLog(PREFIX.length());
            WrappedLines.Line second = log.replaceAll(List.of("first\n", "second\n")).get(1);
            WrappedLines.Line third = log.appendLine("third\nfourth\n");
            log.appendLine("fifth\n");
            WrappedLines.Line sixth = log.appendLine("sixth\n");
            log.appendLine("seventh\n");
            log.removeAll(List.of(sixth, third, second));
            text.set(log.getText());
        });
        assertThat(text.get().lines()).containsExactly("first", "fifth", "seventh");
    }

    @Test
    void aDraggedSelectionCopiesTheTextBetweenItsEnds() throws Exception {
        AtomicReference<String> selected = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            HangingIndentLog log = new HangingIndentLog(PREFIX.length());
            JScrollPane scroll = new JScrollPane(log);
            log.replaceAll(List.of("first line\n", "second line\n", "third line\n"));
            layOut(scroll, 600);
            drag(log, log.boundsOf(0, 6), log.boundsOf(2, 5));
            selected.set(log.getSelectedText());
        });
        assertThat(selected.get()).isEqualTo("line\nsecond line\nthird");
    }

    @Test
    void selectAllCopiesEveryLine() throws Exception {
        AtomicReference<String> selected = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            HangingIndentLog log = new HangingIndentLog(PREFIX.length());
            log.replaceAll(List.of("first\n", "second\n"));
            log.selectAll();
            selected.set(log.getSelectedText());
        });
        assertThat(selected.get()).isEqualTo("first\nsecond\n");
    }

    @Test
    void aSelectionSurvivesAppendsAndTheEvictionOfOtherLines() throws Exception {
        AtomicReference<String> selected = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            HangingIndentLog log = new HangingIndentLog(PREFIX.length());
            JScrollPane scroll = new JScrollPane(log);
            WrappedLines.Line oldest = log.replaceAll(List.of("oldest\n", "kept line\n")).get(0);
            layOut(scroll, 600);
            drag(log, log.boundsOf(1, 0), log.boundsOf(1, 4));
            log.appendLine("newest\n");
            log.removeAll(List.of(oldest));
            selected.set(log.getSelectedText());
        });
        assertThat(selected.get()).isEqualTo("kept");
    }

    @Test
    void evictingASelectedLineDropsTheSelection() throws Exception {
        AtomicReference<String> selected = new AtomicReference<>();
        SwingUtilities.invokeAndWait(() -> {
            HangingIndentLog log = new HangingIndentLog(PREFIX.length());
            JScrollPane scroll = new JScrollPane(log);
            WrappedLines.Line oldest = log.replaceAll(List.of("oldest\n", "next\n")).get(0);
            layOut(scroll, 600);
            drag(log, log.boundsOf(0, 0), log.boundsOf(1, 2));
            log.removeAll(List.of(oldest));
            selected.set(log.getSelectedText());
        });
        assertThat(selected.get()).isEmpty();
    }

    private static void drag(HangingIndentLog log, Rectangle from, Rectangle to) {
        log.dispatchEvent(mouse(log, MouseEvent.MOUSE_PRESSED, from));
        log.dispatchEvent(mouse(log, MouseEvent.MOUSE_DRAGGED, to));
        log.dispatchEvent(mouse(log, MouseEvent.MOUSE_RELEASED, to));
    }

    private static MouseEvent mouse(HangingIndentLog log, int id, Rectangle at) {
        return new MouseEvent(log, id, System.currentTimeMillis(), InputEvent.BUTTON1_DOWN_MASK,
                at.x + 1, at.y + at.height / 2, 1, false, MouseEvent.BUTTON1);
    }

    private static void layOut(JScrollPane scroll, int width) {
        scroll.setSize(width, 200);
        scroll.doLayout();
        scroll.getViewport().doLayout();
        scroll.doLayout();
        scroll.getViewport().doLayout();
    }

    private static boolean wraps(HangingIndentLog log, int urlStart) {
        int last = log.getText().length() - 2;
        return log.boundsOf(0, last).y > log.boundsOf(0, urlStart).y;
    }
}
