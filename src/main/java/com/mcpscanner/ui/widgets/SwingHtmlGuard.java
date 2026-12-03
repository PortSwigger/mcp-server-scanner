package com.mcpscanner.ui.widgets;

import javax.swing.AbstractButton;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JTable;
import javax.swing.table.DefaultTableCellRenderer;

public final class SwingHtmlGuard {

    private static final String HTML_DISABLE = "html.disable";

    private SwingHtmlGuard() {
    }

    public static JLabel label(String text) {
        return literal(new JLabel(), text);
    }

    public static JButton button(String text) {
        return literal(new JButton(), text);
    }

    public static <T extends JLabel> T literal(T emptyLabel, String text) {
        disableHtml(emptyLabel).setText(text);
        return emptyLabel;
    }

    public static <T extends AbstractButton> T literal(T emptyButton, String text) {
        disableHtml(emptyButton).setText(text);
        return emptyButton;
    }

    public static <T extends JComponent> T disableHtml(T component) {
        component.putClientProperty(HTML_DISABLE, Boolean.TRUE);
        return component;
    }

    public static void guardTextColumns(JTable table) {
        table.setDefaultRenderer(String.class, disableHtml(new DefaultTableCellRenderer()));
        table.setDefaultRenderer(Object.class, disableHtml(new DefaultTableCellRenderer()));
    }
}
