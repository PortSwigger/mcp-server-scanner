package com.mcpscanner.ui.access;

import com.mcpscanner.ui.widgets.ColumnFit;

import javax.swing.JTable;
import javax.swing.table.TableColumn;
import java.util.Set;

final class OwnedValuesColumnWidths {

    static final Set<Integer> WIDE = Set.of(OwnedValuesTableModel.VALUE, OwnedValuesTableModel.FOUND_IN);
    private static final int PADDING = 16;
    private static final int WIDE_MIN_WIDTH = 120;

    private final JTable table;

    OwnedValuesColumnWidths(JTable table) {
        this.table = table;
    }

    void apply() {
        for (int index = 0; index < table.getColumnCount(); index++) {
            TableColumn column = table.getColumnModel().getColumn(index);
            int fit = ColumnFit.contentWidth(table, index) + PADDING;
            if (WIDE.contains(index)) {
                column.setMaxWidth(Integer.MAX_VALUE);
                column.setMinWidth(Math.min(fit, WIDE_MIN_WIDTH));
            } else {
                column.setMinWidth(0);
                column.setMaxWidth(fit);
                column.setMinWidth(fit);
            }
            column.setPreferredWidth(fit);
        }
    }
}
