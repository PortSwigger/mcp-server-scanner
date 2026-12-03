package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessRow;
import com.mcpscanner.ui.widgets.FittingTable;
import com.mcpscanner.ui.widgets.RowHeaderTable;
import com.mcpscanner.ui.widgets.SelectAllHeader;
import com.mcpscanner.ui.widgets.SelectedRowTicks;
import com.mcpscanner.ui.widgets.WholeRowScrollPane;

import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.ListSelectionModel;
import javax.swing.event.TableModelEvent;
import javax.swing.table.TableColumn;
import javax.swing.table.TableColumnModel;
import java.awt.event.MouseListener;
import java.util.Collections;
import java.util.List;
import java.util.Optional;

final class MatrixTables {

    private static final int ROW_HEIGHT = 24;

    private final AccessTableModel model;
    private final JTable frozen;
    private final FittingTable scrolling;
    private final AngledHeader frozenHeader;
    private final AngledHeader header;
    private final JScrollPane scrollPane;
    private final SelectAllHeader tickAll;

    MatrixTables(AccessTableModel model) {
        this.model = model;
        this.frozen = new RowHeaderTable(model);
        this.scrolling = new FittingTable(model);
        frozen.setSelectionModel(scrolling.getSelectionModel());
        List.of(frozen, scrolling).forEach(this::configure);
        this.frozenHeader = new AngledHeader(frozen, model);
        this.header = new AngledHeader(scrolling, model);
        frozen.setTableHeader(frozenHeader);
        scrolling.setTableHeader(header);
        selectCellsInOneTableAtATime();
        model.addTableModelListener(event -> {
            if (event.getFirstRow() == TableModelEvent.HEADER_ROW) {
                split();
            }
        });
        split();
        this.tickAll = new SelectAllHeader(frozen, model, AccessTableModel.TICK_COLUMN, "items", "to check");
        tickAll.install();
        both().forEach(table -> SelectedRowTicks.install(table, AccessTableModel.TICK_COLUMN));
        this.scrollPane = new WholeRowScrollPane(scrolling);
        scrollPane.setRowHeaderView(frozen);
        scrollPane.setCorner(JScrollPane.UPPER_LEFT_CORNER, frozenHeader);
    }

    JTable frozen() {
        return frozen;
    }

    FittingTable scrolling() {
        return scrolling;
    }

    AngledHeader header() {
        return header;
    }

    JScrollPane scrollPane() {
        return scrollPane;
    }

    SelectAllHeader tickAll() {
        return tickAll;
    }

    List<JTable> both() {
        return List.of(frozen, scrolling);
    }

    int selectedRow() {
        return scrolling.getSelectedRow();
    }

    Optional<Integer> selectedModelColumn() {
        return both().stream().filter(table -> table.getSelectedColumn() >= 0).findFirst()
                .map(table -> table.convertColumnIndexToModel(table.getSelectedColumn()));
    }

    void select(int row, int modelColumn) {
        JTable table = tableFor(modelColumn);
        table.changeSelection(row, table.convertColumnIndexToView(modelColumn), false, false);
    }

    JTable tableFor(int modelColumn) {
        return model.columnAt(modelColumn).frozen() ? frozen : scrolling;
    }

    void onSelectionChange(Runnable listener) {
        scrolling.getSelectionModel().addListSelectionListener(event -> listener.run());
        both().forEach(table -> table.getColumnModel().getSelectionModel()
                .addListSelectionListener(event -> listener.run()));
    }

    void addMouseListener(MouseListener listener) {
        both().forEach(table -> table.addMouseListener(listener));
    }

    private void configure(JTable table) {
        table.setAutoCreateColumnsFromModel(false);
        table.setRowHeight(ROW_HEIGHT);
        table.setCellSelectionEnabled(true);
        table.setSelectionMode(ListSelectionModel.SINGLE_SELECTION);
        table.setDefaultRenderer(AccessRow.class, new AccessCellRenderer(model));
    }

    private void split() {
        both().forEach(MatrixTables::removeAllColumns);
        for (int index = 0; index < model.getColumnCount(); index++) {
            tableFor(index).addColumn(new TableColumn(index));
        }
    }

    private static void removeAllColumns(JTable table) {
        TableColumnModel columns = table.getColumnModel();
        Collections.list(columns.getColumns()).forEach(columns::removeColumn);
    }

    private void selectCellsInOneTableAtATime() {
        clearOtherWhenSelected(frozen, scrolling);
        clearOtherWhenSelected(scrolling, frozen);
    }

    private static void clearOtherWhenSelected(JTable chosen, JTable other) {
        ListSelectionModel columns = chosen.getColumnModel().getSelectionModel();
        columns.addListSelectionListener(event -> {
            if (!columns.isSelectionEmpty()) {
                other.getColumnModel().getSelectionModel().clearSelection();
            }
        });
    }
}
