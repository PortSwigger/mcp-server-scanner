package com.mcpscanner.ui.access;

import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.ThemeColors;
import com.mcpscanner.ui.widgets.WrapLayout;

import javax.swing.BorderFactory;
import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.FlowLayout;

final class SymbolKey extends JPanel {

    static final String COLOURED = "A coloured cell is the one behind the result.";

    private final JLabel same = entry(CellSymbol.FULL, "");

    SymbolKey() {
        super(new WrapLayout(FlowLayout.LEADING, 16, 2));
        setBorder(BorderFactory.createEmptyBorder(2, 4, 2, 4));
        add(same);
        add(entry(CellSymbol.HALF, "Succeeded, different result"));
        add(entry(CellSymbol.EMPTY, "Refused"));
        add(entry(CellSymbol.DASH, "Not checked or not compared"));
        add(muted(SwingHtmlGuard.label(COLOURED)));
        showBaseline("the baseline");
    }

    void showBaseline(String name) {
        same.setText("Same result as " + name);
    }

    String sameText() {
        return same.getText();
    }

    private static JLabel entry(CellSymbol symbol, String text) {
        JLabel label = SwingHtmlGuard.literal(new JLabel(new CellSymbolIcon(symbol), JLabel.LEADING), text);
        label.setIconTextGap(6);
        return muted(label);
    }

    private static JLabel muted(JLabel label) {
        label.setForeground(ThemeColors.muted());
        return label;
    }
}
