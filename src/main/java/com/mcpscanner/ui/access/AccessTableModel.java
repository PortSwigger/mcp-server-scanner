package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessFilter;
import com.mcpscanner.access.AccessResult;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.access.AccessSnapshot;

import javax.swing.table.AbstractTableModel;
import java.util.List;

final class AccessTableModel extends AbstractTableModel {

    static final int TICK_COLUMN = 0;

    private final AccessTicks ticks;
    private AccessSnapshot snapshot = new AccessSnapshot(false, List.of(), List.of());
    private List<AccessColumn> columns = AccessColumns.plain().of(snapshot);
    private List<AccessRow> rows = List.of();

    AccessTableModel() {
        this(new AccessTicks());
    }

    AccessTableModel(AccessTicks ticks) {
        this.ticks = ticks;
    }

    void show(AccessSnapshot next, AccessFilter filter, AccessColumns columnSource) {
        List<AccessColumn> nextColumns = columnSource.of(next);
        boolean structureChanged = !nextColumns.equals(columns);
        snapshot = next;
        columns = nextColumns;
        rows = next.rows(filter);
        if (structureChanged) {
            fireTableStructureChanged();
        } else {
            fireTableDataChanged();
        }
    }

    AccessSnapshot snapshot() {
        return snapshot;
    }

    AccessRow rowAt(int index) {
        return rows.get(index);
    }

    AccessResult resultAt(int index) {
        return snapshot.result(rows.get(index));
    }

    AccessColumn columnAt(int index) {
        return columns.get(index);
    }

    List<AccessColumn> columns() {
        return columns;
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
        return columns.get(column).title();
    }

    @Override
    public Class<?> getColumnClass(int column) {
        return isTick(column) ? Boolean.class : AccessRow.class;
    }

    @Override
    public Object getValueAt(int row, int column) {
        return isTick(column) ? ticks.ticked(rows.get(row).item()) : rows.get(row);
    }

    @Override
    public boolean isCellEditable(int row, int column) {
        return isTick(column);
    }

    @Override
    public void setValueAt(Object value, int row, int column) {
        if (isTick(column) && value instanceof Boolean ticked) {
            ticks.tick(rows.get(row).item(), ticked);
            fireTableCellUpdated(row, column);
        }
    }

    private boolean isTick(int column) {
        return columns.get(column) instanceof AccessColumn.Tick;
    }
}
