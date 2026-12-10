package com.mcpscanner.ui;

import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.logging.McpEventLog.LogEntry;
import com.mcpscanner.logging.RetainedLogEntries;
import com.mcpscanner.ui.widgets.CoalescingEdtQueue;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.Tooltips;
import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollBar;
import javax.swing.JScrollPane;
import javax.swing.ScrollPaneConstants;
import java.awt.BorderLayout;
import java.util.ArrayList;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Consumer;

public final class LoggerPanel extends JPanel {

    private static final int AUTO_SCROLL_THRESHOLD_PX = 2;

    private final HangingIndentLog textArea = new HangingIndentLog(LogLine.PREFIX_COLUMNS);
    private final JScrollPane scrollPane;
    private final RetainedLogEntries entries = new RetainedLogEntries();
    private final JComboBox<LogLevelFilter> levelFilter = new JComboBox<>(LogLevelFilter.values());
    private final JButton clearButton = SwingHtmlGuard.button("Clear");
    private final Map<LogEntry, WrappedLines.Line> shownLines = new IdentityHashMap<>();
    private final CoalescingEdtQueue<LogEntry> arrivals = new CoalescingEdtQueue<>(this::appendOnEdt);
    private final McpEventLog eventLog;
    private final Consumer<LogEntry> logListener = arrivals::offer;

    public LoggerPanel(McpEventLog eventLog) {
        super(new BorderLayout());
        this.eventLog = eventLog;

        this.scrollPane = new JScrollPane(textArea,
                ScrollPaneConstants.VERTICAL_SCROLLBAR_AS_NEEDED, ScrollPaneConstants.HORIZONTAL_SCROLLBAR_NEVER);

        add(scrollPane, BorderLayout.CENTER);
        add(buildFooter(), BorderLayout.SOUTH);

        eventLog.subscribe(logListener).forEach(entries::add);
        levelFilter.addActionListener(event -> rerender());
        rerender();
    }

    public void dispose() {
        eventLog.unsubscribe(logListener);
    }

    private JPanel buildFooter() {
        JPanel footer = new JPanel(new BorderLayout());
        footer.setBorder(BorderFactory.createEmptyBorder(4, 8, 4, 8));
        footer.add(buildButtonRow(), BorderLayout.NORTH);
        return footer;
    }

    private JPanel buildButtonRow() {
        JPanel row = new JPanel();
        row.setLayout(new BoxLayout(row, BoxLayout.LINE_AXIS));

        JButton copyButton = SwingHtmlGuard.button("Copy all");
        copyButton.addActionListener(e -> textArea.copyAll());

        clearButton.addActionListener(e -> clear());
        Tooltips.set(levelFilter, "Show entries of this level and above");
        levelFilter.setMaximumSize(levelFilter.getPreferredSize());
        JLabel showLabel = SwingHtmlGuard.label("Show:");
        showLabel.setLabelFor(levelFilter);

        row.add(showLabel);
        row.add(Box.createHorizontalStrut(4));
        row.add(levelFilter);
        row.add(Box.createHorizontalStrut(8));
        row.add(copyButton);
        row.add(Box.createHorizontalStrut(8));
        row.add(clearButton);
        row.add(Box.createHorizontalGlue());
        return row;
    }

    private void appendOnEdt(List<LogEntry> arrived) {
        boolean wasAtBottom = isScrolledToBottom();
        List<WrappedLines.Line> evicted = new ArrayList<>();
        arrived.forEach(entry -> append(entry, evicted));
        textArea.removeAll(evicted);
        if (wasAtBottom) {
            textArea.scrollToEnd();
        }
    }

    private void append(LogEntry entry, List<WrappedLines.Line> evictedLines) {
        List<LogEntry> evicted = entries.add(entry);
        if (selectedFilter().accepts(entry.level())) {
            shownLines.put(entry, textArea.appendLine(LogLine.of(entry)));
        }
        evicted.forEach(gone -> Optional.ofNullable(shownLines.remove(gone)).ifPresent(evictedLines::add));
    }

    private void rerender() {
        LogLevelFilter filter = selectedFilter();
        List<LogEntry> shown = entries.snapshot().stream().filter(entry -> filter.accepts(entry.level())).toList();
        List<WrappedLines.Line> lines = textArea.replaceAll(shown.stream().map(LogLine::of).toList());
        shownLines.clear();
        for (int index = 0; index < shown.size(); index++) {
            shownLines.put(shown.get(index), lines.get(index));
        }
        textArea.scrollToEnd();
    }

    private void clear() {
        entries.clear();
        rerender();
    }

    private LogLevelFilter selectedFilter() {
        return (LogLevelFilter) levelFilter.getSelectedItem();
    }

    private boolean isScrolledToBottom() {
        JScrollBar vbar = scrollPane.getVerticalScrollBar();
        return (vbar.getValue() + vbar.getVisibleAmount()) >= vbar.getMaximum() - AUTO_SCROLL_THRESHOLD_PX;
    }
}
