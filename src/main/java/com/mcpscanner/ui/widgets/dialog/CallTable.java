package com.mcpscanner.ui.widgets.dialog;

import com.mcpscanner.ui.widgets.ColumnFit;
import com.mcpscanner.ui.widgets.FittingTable;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;

import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.table.AbstractTableModel;
import javax.swing.table.TableColumn;
import java.awt.Dimension;
import java.awt.Rectangle;
import java.util.Collections;
import java.util.List;

public final class CallTable extends JScrollPane {

    private static final int MAX_VISIBLE_ROWS = 8;
    private static final int CELL_PADDING = 16;

    private final JTable table;

    public CallTable(List<String> columns, List<List<String>> rows) {
        this(new FittingTable(new ReadOnlyRows(columns, rows)));
    }

    public CallTable(JTable table) {
        super(table);
        this.table = table;
        SwingHtmlGuard.guardTextColumns(table);
        table.setFillsViewportHeight(true);
        table.getTableHeader().setReorderingAllowed(false);
        fitColumnsToContent();
    }

    @Override
    public Dimension getPreferredSize() {
        return new Dimension(DialogShell.CONTENT_WIDTH, visibleHeight());
    }

    public JTable table() {
        return table;
    }

    public void fitColumnsToContent() {
        for (int column = 0; column < table.getColumnCount(); column++) {
            TableColumn tableColumn = table.getColumnModel().getColumn(column);
            int width = ColumnFit.contentWidth(table, column) + CELL_PADDING;
            tableColumn.setMinWidth(width);
            tableColumn.setPreferredWidth(width);
        }
    }

    private int visibleHeight() {
        int rows = Math.min(MAX_VISIBLE_ROWS, table.getRowCount());
        int body = rows == 0 ? table.getRowHeight() : rowsHeight(rows);
        int header = table.getTableHeader().getPreferredSize().height;
        int sideways = scrollsSideways() ? getHorizontalScrollBar().getPreferredSize().height : 0;
        return getInsets().top + header + body + sideways + getInsets().bottom;
    }

    private int rowsHeight(int rows) {
        Rectangle last = table.getCellRect(rows - 1, 0, true);
        return last.y + last.height;
    }

    private boolean scrollsSideways() {
        int columns = Collections.list(table.getColumnModel().getColumns()).stream()
                .mapToInt(TableColumn::getMinWidth).sum();
        return columns > DialogShell.CONTENT_WIDTH - getInsets().left - getInsets().right;
    }

    private static final class ReadOnlyRows extends AbstractTableModel {

        private final List<String> columns;
        private final List<List<String>> rows;

        ReadOnlyRows(List<String> columns, List<List<String>> rows) {
            this.columns = List.copyOf(columns);
            this.rows = rows.stream().map(List::copyOf).toList();
        }

        @Override
        public int getRowCount() {
            return rows.size();
        }

        @Override
        public int getColumnCount() {
            return columns.size();
        }

        @Override
        public String getColumnName(int column) {
            return columns.get(column);
        }

        @Override
        public Class<?> getColumnClass(int column) {
            return String.class;
        }

        @Override
        public Object getValueAt(int row, int column) {
            return rows.get(row).get(column);
        }
    }
}
