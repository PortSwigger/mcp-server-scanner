package com.mcpscanner.ui.widgets;

import javax.swing.AbstractAction;
import javax.swing.JComponent;
import javax.swing.JTable;
import javax.swing.KeyStroke;
import java.awt.event.ActionEvent;
import java.awt.event.KeyEvent;

public final class SelectedRowTicks {

    private static final String TOGGLE_ACTION = "toggleTick";

    private final JTable table;
    private final int modelColumn;

    private SelectedRowTicks(JTable table, int modelColumn) {
        this.table = table;
        this.modelColumn = modelColumn;
    }

    public static void install(JTable table, int modelColumn) {
        SelectedRowTicks ticks = new SelectedRowTicks(table, modelColumn);
        table.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(KeyEvent.VK_SPACE, 0), TOGGLE_ACTION);
        table.getActionMap().put(TOGGLE_ACTION, new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent event) {
                ticks.toggleSelectedRows();
            }
        });
    }

    private void toggleSelectedRows() {
        int[] viewRows = table.getSelectedRows();
        if (viewRows.length == 0) {
            return;
        }
        boolean ticked = !isTicked(table.convertRowIndexToModel(viewRows[0]));
        for (int viewRow : viewRows) {
            table.getModel().setValueAt(ticked, table.convertRowIndexToModel(viewRow), modelColumn);
        }
        for (int viewRow : viewRows) {
            table.addRowSelectionInterval(viewRow, viewRow);
        }
    }

    private boolean isTicked(int modelRow) {
        return Boolean.TRUE.equals(table.getModel().getValueAt(modelRow, modelColumn));
    }
}
