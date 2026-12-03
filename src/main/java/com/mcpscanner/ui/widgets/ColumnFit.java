package com.mcpscanner.ui.widgets;

import javax.swing.JTable;
import javax.swing.table.TableCellRenderer;
import java.util.stream.IntStream;

public final class ColumnFit {

    private ColumnFit() {
    }

    public static int contentWidth(JTable table, int column) {
        return Math.max(headerWidth(table, column), widestCell(table, column));
    }

    private static int widestCell(JTable table, int column) {
        return IntStream.range(0, table.getRowCount())
                .map(row -> table.prepareRenderer(table.getCellRenderer(row, column), row, column)
                        .getPreferredSize().width)
                .max().orElse(0);
    }

    private static int headerWidth(JTable table, int column) {
        if (table.getTableHeader() == null) {
            return 0;
        }
        TableCellRenderer own = table.getColumnModel().getColumn(column).getHeaderRenderer();
        TableCellRenderer renderer = own != null ? own : table.getTableHeader().getDefaultRenderer();
        return renderer.getTableCellRendererComponent(table, table.getColumnName(column), false, false, -1, column)
                .getPreferredSize().width;
    }
}
