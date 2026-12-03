package com.mcpscanner.ui.access;

import com.mcpscanner.identity.MinedValue;
import com.mcpscanner.identity.OwnedValue;
import com.mcpscanner.identity.ValueScope;

import javax.swing.table.AbstractTableModel;
import java.util.List;
import java.util.Optional;

final class OwnedValuesTableModel extends AbstractTableModel {

    static final String[] COLUMNS = {"Value", "Argument", "Found in", "Scope", "Origin"};
    static final int VALUE = 0;
    static final int ARGUMENT = 1;
    static final int FOUND_IN = 2;
    static final int SCOPE = 3;
    static final String OWN = "Own";
    static final String OWN_TOOLTIP = "Matched by this user's private marker, so it counts as this user's own ID.";
    private static final String NONE = "—";

    private List<OwnedValue> rows = List.of();

    void show(List<OwnedValue> values) {
        rows = List.copyOf(values);
        fireTableDataChanged();
    }

    Optional<OwnedValue> at(int row) {
        return row >= 0 && row < rows.size() ? Optional.of(rows.get(row)) : Optional.empty();
    }

    @Override
    public int getRowCount() {
        return rows.size();
    }

    @Override
    public int getColumnCount() {
        return COLUMNS.length;
    }

    @Override
    public String getColumnName(int column) {
        return COLUMNS[column];
    }

    @Override
    public Class<?> getColumnClass(int column) {
        return String.class;
    }

    Optional<String> tooltipAt(int row, int column) {
        return column == SCOPE ? at(row).flatMap(OwnedValuesTableModel::mined)
                .filter(mined -> mined.scope() == ValueScope.ATTRIBUTED).map(mined -> OWN_TOOLTIP)
                : Optional.empty();
    }

    @Override
    public Object getValueAt(int row, int column) {
        OwnedValue value = rows.get(row);
        return switch (column) {
            case VALUE -> value.value();
            case ARGUMENT -> value.argument();
            case FOUND_IN -> mined(value).map(mined -> mined.source().operation() + " · " + mined.source().fieldPath())
                    .orElse(NONE);
            case SCOPE -> mined(value).map(mined -> scope(mined.scope())).orElse(NONE);
            default -> value instanceof MinedValue ? "Collected" : "Entered";
        };
    }

    private static Optional<MinedValue> mined(OwnedValue value) {
        return value instanceof MinedValue mined ? Optional.of(mined) : Optional.empty();
    }

    private static String scope(ValueScope scope) {
        return switch (scope) {
            case PRIVATE -> "Private";
            case ATTRIBUTED -> OWN;
            case SHARED -> "Shared";
        };
    }
}
