package com.mcpscanner.ui.widgets;

import javax.swing.JTable;
import javax.swing.table.TableModel;
import java.awt.Dimension;

public class RowHeaderTable extends JTable {

    public RowHeaderTable(TableModel model) {
        super(model);
    }

    @Override
    public Dimension getPreferredScrollableViewportSize() {
        return new Dimension(getPreferredSize().width, super.getPreferredScrollableViewportSize().height);
    }
}
