package com.mcpscanner.ui.widgets.dialog;

import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.ThemeColors;
import com.mcpscanner.ui.widgets.WrappingText;

import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.Dimension;
import java.awt.GridBagConstraints;
import java.awt.GridBagLayout;
import java.awt.Insets;
import java.util.List;

public final class FactList extends JPanel {

    private static final int LABEL_WIDTH = 110;
    private static final int COLUMN_GAP = 12;
    private static final int ROW_GAP = 6;
    private static final int VALUE_WIDTH = DialogShell.CONTENT_WIDTH - LABEL_WIDTH - COLUMN_GAP;

    public record Fact(String label, String value) {
    }

    public FactList(List<Fact> facts) {
        super(new GridBagLayout());
        setOpaque(false);
        for (int row = 0; row < facts.size(); row++) {
            addFact(facts.get(row), row);
        }
    }

    private void addFact(Fact fact, int row) {
        int top = row == 0 ? 0 : ROW_GAP;
        WrappingText value = new WrappingText(fact.value()).fixedWidth(VALUE_WIDTH);
        add(label(fact.label(), value), cell(0, row, new Insets(top, 0, 0, COLUMN_GAP)));
        add(value, cell(1, row, new Insets(top, 0, 0, 0)));
    }

    private static JLabel label(String text, WrappingText value) {
        JLabel label = SwingHtmlGuard.label(text);
        label.setLabelFor(value);
        label.setForeground(ThemeColors.muted());
        label.setPreferredSize(new Dimension(LABEL_WIDTH, label.getPreferredSize().height));
        return label;
    }

    private static GridBagConstraints cell(int column, int row, Insets insets) {
        GridBagConstraints constraints = new GridBagConstraints();
        constraints.gridx = column;
        constraints.gridy = row;
        constraints.weightx = column;
        constraints.anchor = GridBagConstraints.FIRST_LINE_START;
        constraints.fill = GridBagConstraints.HORIZONTAL;
        constraints.insets = insets;
        return constraints;
    }
}
