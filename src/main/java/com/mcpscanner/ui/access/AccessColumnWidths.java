package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessRow;
import com.mcpscanner.ui.widgets.SelectAllHeader;

import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.table.TableColumn;
import java.awt.FontMetrics;
import java.awt.Insets;
import java.util.Collections;
import java.util.stream.IntStream;

final class AccessColumnWidths {

    static final int SYMBOL_WIDTH = 38;
    static final int RESULT_WIDTH = 110;
    static final int ITEM_MIN_WIDTH = 160;
    static final int ITEM_SQUEEZED_WIDTH = 120;
    static final int ITEM_UNLAID_CAP = 360;
    private static final int ITEM_PADDING = 16;
    private static final double ITEMS_SHOWN_WHOLE = 0.9;

    private final MatrixTables tables;
    private final AccessTableModel model;
    private int fittedWidth = -1;

    AccessColumnWidths(MatrixTables tables, AccessTableModel model) {
        this.tables = tables;
        this.model = model;
    }

    void fitToWidth() {
        int width = tables.scrollPane().getWidth();
        if (width != fittedWidth) {
            fittedWidth = width;
            apply();
        }
    }

    void apply() {
        sizeScrollingColumns();
        sizeFrozenColumns();
        tables.both().forEach(JTable::revalidate);
        tables.scrollPane().revalidate();
    }

    int itemFit() {
        JTable frozen = tables.frozen();
        int item = frozen.convertColumnIndexToView(itemModelIndex());
        return item < 0 ? ITEM_MIN_WIDTH : Math.max(ITEM_MIN_WIDTH, mostItemsWidth(frozen, item) + ITEM_PADDING);
    }

    private static int mostItemsWidth(JTable frozen, int item) {
        FontMetrics metrics = frozen.getFontMetrics(frozen.getFont());
        int[] widths = IntStream.range(0, frozen.getRowCount())
                .map(row -> metrics.stringWidth(AccessCellText.item(((AccessRow) frozen.getValueAt(row, item)).item())))
                .sorted().toArray();
        return widths.length == 0 ? 0 : widths[(int) Math.ceil(widths.length * ITEMS_SHOWN_WHOLE) - 1];
    }

    int itemWidth() {
        int available = available();
        int room = available - SelectAllHeader.COLUMN_WIDTH - RESULT_WIDTH - tables.scrolling().minimumColumnsWidth();
        int wanted = available > 0 ? Math.min(itemFit(), room) : Math.min(itemFit(), ITEM_UNLAID_CAP);
        return Math.max(ITEM_SQUEEZED_WIDTH, wanted);
    }

    private void sizeScrollingColumns() {
        for (TableColumn column : Collections.list(tables.scrolling().getColumnModel().getColumns())) {
            if (model.columnAt(column.getModelIndex()).angled()) {
                fix(column, SYMBOL_WIDTH);
            }
        }
        sizeSpacer();
    }

    private void sizeFrozenColumns() {
        for (TableColumn column : Collections.list(tables.frozen().getColumnModel().getColumns())) {
            AccessColumn accessColumn = model.columnAt(column.getModelIndex());
            fix(column, frozenWidth(accessColumn));
        }
    }

    private int frozenWidth(AccessColumn column) {
        if (column instanceof AccessColumn.Item) {
            return itemWidth();
        }
        return column instanceof AccessColumn.Tick ? SelectAllHeader.COLUMN_WIDTH : RESULT_WIDTH;
    }

    private void sizeSpacer() {
        for (TableColumn spacer : Collections.list(tables.scrolling().getColumnModel().getColumns())) {
            if (model.columnAt(spacer.getModelIndex()) instanceof AccessColumn.Spacer) {
                int overhang = tables.header().overhang();
                spacer.setMinWidth(0);
                spacer.setMaxWidth(Integer.MAX_VALUE);
                spacer.setMinWidth(overhang);
                spacer.setPreferredWidth(overhang);
            }
        }
        tables.header().revalidate();
    }

    private int itemModelIndex() {
        for (int index = 0; index < model.getColumnCount(); index++) {
            if (model.columnAt(index) instanceof AccessColumn.Item) {
                return index;
            }
        }
        return -1;
    }

    private int available() {
        JScrollPane pane = tables.scrollPane();
        Insets insets = pane.getInsets();
        int scrollBar = pane.getVerticalScrollBar().isVisible() ? pane.getVerticalScrollBar().getWidth() : 0;
        return Math.max(0, pane.getWidth() - insets.left - insets.right - scrollBar);
    }

    private static void fix(TableColumn column, int width) {
        column.setMinWidth(0);
        column.setMaxWidth(width);
        column.setMinWidth(width);
        column.setPreferredWidth(width);
    }
}
