package com.mcpscanner.ui;

import javax.swing.table.AbstractTableModel;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

public abstract class SelectableInventoryTableModel<T>
        extends AbstractTableModel
        implements InventoryTableModel<T> {

    static final int SELECT_COLUMN_INDEX = 0;
    private static final int MARKED_EXTRA_COLUMN = 0;
    private static final String SELECT_COLUMN_NAME = "Scan";

    private final List<SelectableRow<T>> rows = new ArrayList<>();
    private final Map<Object, Boolean> chosenTicks = new HashMap<>();

    protected abstract String[] extraColumnNames();

    protected abstract Object extraValueAt(T item, int extraColumnIndex);

    protected abstract String filterText(T item);

    protected Object tickKey(T item) {
        return item;
    }

    final String filterTextAt(int row) {
        T item = rows.get(row).item;
        return String.valueOf(MalformedRows.mark(item, filterText(item)));
    }

    @Override
    public final int getRowCount() {
        return rows.size();
    }

    @Override
    public final int getColumnCount() {
        return extraColumnNames().length + 1;
    }

    @Override
    public final String getColumnName(int column) {
        if (column == SELECT_COLUMN_INDEX) {
            return SELECT_COLUMN_NAME;
        }
        return extraColumnNames()[column - 1];
    }

    @Override
    public final Class<?> getColumnClass(int column) {
        if (column == SELECT_COLUMN_INDEX) {
            return Boolean.class;
        }
        return String.class;
    }

    @Override
    public final boolean isCellEditable(int row, int column) {
        return column == SELECT_COLUMN_INDEX && isTickable(row);
    }

    @Override
    public final Object getValueAt(int row, int column) {
        SelectableRow<T> entry = rows.get(row);
        if (column == SELECT_COLUMN_INDEX) {
            return entry.selected;
        }
        int extraColumn = column - 1;
        Object value = extraValueAt(entry.item, extraColumn);
        return extraColumn == MARKED_EXTRA_COLUMN ? MalformedRows.mark(entry.item, value) : value;
    }

    @Override
    public final void setValueAt(Object value, int row, int column) {
        if (column == SELECT_COLUMN_INDEX && value instanceof Boolean checked && isTickable(row)) {
            SelectableRow<T> entry = rows.get(row);
            entry.selected = checked;
            chosenTicks.put(tickKey(entry.item), checked);
            fireTableCellUpdated(row, column);
        }
    }

    @Override
    public final void populate(List<T> items) {
        rows.clear();
        for (T item : items) {
            boolean tickable = !MalformedRows.isMalformed(item);
            rows.add(new SelectableRow<>(item, tickable && chosenTicks.getOrDefault(tickKey(item), true)));
        }
        fireTableDataChanged();
    }

    final void forgetTicks() {
        chosenTicks.clear();
    }

    @Override
    public final T rowAt(int modelRow) {
        if (modelRow < 0 || modelRow >= rows.size()) {
            return null;
        }
        return rows.get(modelRow).item;
    }

    public final List<T> selectedItems() {
        List<T> result = new ArrayList<>();
        for (SelectableRow<T> entry : rows) {
            if (entry.selected) {
                result.add(entry.item);
            }
        }
        return result;
    }

    public final boolean isSelected(int modelRow) {
        if (modelRow < 0 || modelRow >= rows.size()) {
            return false;
        }
        return rows.get(modelRow).selected;
    }

    private boolean isTickable(int modelRow) {
        return !MalformedRows.isMalformed(rowAt(modelRow));
    }

    private static final class SelectableRow<T> {
        final T item;
        boolean selected;

        SelectableRow(T item, boolean selected) {
            this.item = item;
            this.selected = selected;
        }
    }
}
