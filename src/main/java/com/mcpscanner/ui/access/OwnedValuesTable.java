package com.mcpscanner.ui.access;

import com.mcpscanner.ui.widgets.Tooltips;

import javax.swing.JTable;
import java.awt.event.MouseEvent;
import java.util.Optional;

final class OwnedValuesTable extends JTable {

    private final OwnedValuesTableModel model;

    OwnedValuesTable(OwnedValuesTableModel model) {
        super(model);
        this.model = model;
    }

    @Override
    public String getToolTipText(MouseEvent event) {
        int row = rowAtPoint(event.getPoint());
        int column = columnAtPoint(event.getPoint());
        if (row < 0 || column < 0) {
            return null;
        }
        Optional<String> own = model.tooltipAt(convertRowIndexToModel(row), convertColumnIndexToModel(column));
        return own.isPresent() ? Tooltips.text(own.get()) : super.getToolTipText(event);
    }
}
