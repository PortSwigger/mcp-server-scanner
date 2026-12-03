package com.mcpscanner.ui.widgets;

import javax.swing.JTable;
import javax.swing.JViewport;
import javax.swing.table.TableColumn;
import javax.swing.table.TableModel;
import java.util.Collections;

public class FittingTable extends JTable {

    public FittingTable(TableModel model) {
        super(model);
    }

    @Override
    public boolean getScrollableTracksViewportWidth() {
        return getParent() instanceof JViewport viewport && viewport.getWidth() >= minimumColumnsWidth();
    }

    public int minimumColumnsWidth() {
        return Collections.list(getColumnModel().getColumns()).stream().mapToInt(TableColumn::getMinWidth).sum();
    }
}
