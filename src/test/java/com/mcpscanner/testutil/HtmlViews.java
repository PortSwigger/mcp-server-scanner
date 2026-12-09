package com.mcpscanner.testutil;

import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JTable;
import javax.swing.plaf.basic.BasicHTML;
import java.awt.Component;
import java.util.ArrayList;
import java.util.List;

public final class HtmlViews {

    private static final String IMAGE_BEACON_PREFIX = "<html><img src=";

    private HtmlViews() {
    }

    public static boolean rendersLiterally(JComponent component) {
        return Boolean.TRUE.equals(component.getClientProperty("html.disable"))
                && component.getClientProperty(BasicHTML.propertyKey) == null;
    }

    public static List<JLabel> renderedTextCells(JTable table) {
        List<JLabel> cells = new ArrayList<>();
        for (int row = 0; row < table.getRowCount(); row++) {
            for (int column = 0; column < table.getColumnCount(); column++) {
                Component cell = table.prepareRenderer(table.getCellRenderer(row, column), row, column);
                if (cell instanceof JLabel label) {
                    cells.add(label);
                }
            }
        }
        return cells;
    }

    public static String imageBeacon(String url) {
        return IMAGE_BEACON_PREFIX + url + ">";
    }
}
