package com.mcpscanner.ui.widgets;

import javax.swing.JScrollPane;
import javax.swing.JTable;
import javax.swing.JViewport;
import javax.swing.ScrollPaneLayout;
import java.awt.Container;
import java.awt.Point;
import java.awt.Rectangle;

public final class WholeRowScrollPane extends JScrollPane {

    public WholeRowScrollPane(JTable table) {
        super(table);
        setLayout(new WholeRowLayout(table));
    }

    private static final class WholeRowLayout extends ScrollPaneLayout {

        private final JTable table;

        private WholeRowLayout(JTable table) {
            this.table = table;
        }

        @Override
        public void layoutContainer(Container parent) {
            int scrolledTo = viewport == null ? 0 : viewport.getViewPosition().y;
            super.layoutContainer(parent);
            if (viewport == null || table.getRowHeight() <= 0) {
                return;
            }
            Rectangle bounds = viewport.getBounds();
            int partialRow = bounds.height % table.getRowHeight();
            if (table.getPreferredSize().height > bounds.height && bounds.height > partialRow) {
                trim(viewport, partialRow);
                trim(rowHead, partialRow);
                keepScrolledTo(scrolledTo);
            }
        }

        private void keepScrolledTo(int scrolledTo) {
            int lowest = Math.max(0, viewport.getViewSize().height - viewport.getExtentSize().height);
            Point position = viewport.getViewPosition();
            int restored = Math.min(scrolledTo, lowest);
            if (restored != position.y) {
                viewport.setViewPosition(new Point(position.x, restored));
            }
        }

        private static void trim(JViewport port, int partialRow) {
            if (port != null) {
                Rectangle bounds = port.getBounds();
                port.setBounds(bounds.x, bounds.y, bounds.width, bounds.height - partialRow);
            }
        }
    }
}
