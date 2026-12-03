package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessFilter;
import com.mcpscanner.access.AccessSnapshot;
import com.mcpscanner.ui.widgets.DotIcon;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.ThemeColors;
import com.mcpscanner.ui.widgets.WrapLayout;

import javax.swing.BorderFactory;
import javax.swing.JComboBox;
import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.Arrays;
import java.util.List;

final class AccessCountsLine extends JPanel {

    private final JPanel counts = new JPanel(new WrapLayout(FlowLayout.LEADING, 14, 2));
    private final JComboBox<AccessFilter> filter = new JComboBox<>(AccessFilter.values());

    AccessCountsLine(Runnable filterChanged) {
        super(new BorderLayout(8, 0));
        setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 1, 0, ThemeColors.separator()),
                BorderFactory.createEmptyBorder(2, 4, 2, 8)));
        filter.addActionListener(event -> filterChanged.run());
        JPanel show = new JPanel(new FlowLayout(FlowLayout.TRAILING, 6, 2));
        show.add(SwingHtmlGuard.label("Show"));
        show.add(filter);
        add(counts, BorderLayout.CENTER);
        add(show, BorderLayout.EAST);
    }

    void show(AccessSnapshot snapshot) {
        counts.removeAll();
        counts.add(SwingHtmlGuard.label(AccessCountsText.items(snapshot)));
        AccessCountsText.counts(snapshot).forEach(count -> counts.add(label(count)));
        counts.revalidate();
        counts.repaint();
    }

    AccessFilter filter() {
        return (AccessFilter) filter.getSelectedItem();
    }

    JComboBox<AccessFilter> filterCombo() {
        return filter;
    }

    List<String> texts() {
        return Arrays.stream(counts.getComponents()).map(component -> ((JLabel) component).getText())
                .toList();
    }

    private static JLabel label(AccessCountsText.Count count) {
        JLabel label = SwingHtmlGuard.label(count.text());
        CellTone.of(count.result()).accent().ifPresentOrElse(accent -> label.setIcon(new DotIcon(() -> accent)),
                () -> label.setForeground(ThemeColors.muted()));
        return label;
    }
}
