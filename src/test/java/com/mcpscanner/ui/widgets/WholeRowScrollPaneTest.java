package com.mcpscanner.ui.widgets;

import org.junit.jupiter.api.Test;

import javax.swing.JTable;
import javax.swing.SwingUtilities;
import javax.swing.table.DefaultTableModel;

import static org.assertj.core.api.Assertions.assertThat;

class WholeRowScrollPaneTest {

    private static final int ROW_HEIGHT = 20;

    @Test
    void aTableTallerThanTheViewShowsOnlyWholeRows() throws Exception {
        WholeRowScrollPane scroll = laidOut(40, 230);

        assertThat(scroll.getViewport().getHeight() % ROW_HEIGHT).isZero();
        assertThat(scroll.getViewport().getHeight()).isPositive();
    }

    @Test
    void aTableThatFitsKeepsTheFullView() throws Exception {
        WholeRowScrollPane scroll = laidOut(3, 230);

        assertThat(scroll.getViewport().getHeight() % ROW_HEIGHT).isNotZero();
    }

    @Test
    void scrolledToTheBottomTheLastRowStaysWholeAfterAnotherLayout() throws Exception {
        WholeRowScrollPane scroll = laidOut(40, 230);
        SwingUtilities.invokeAndWait(() -> {
            JTable table = (JTable) scroll.getViewport().getView();
            table.scrollRectToVisible(table.getCellRect(39, 0, true));
            scroll.doLayout();
            scroll.getViewport().doLayout();

            assertThat(scroll.getViewport().getViewRect().contains(table.getCellRect(39, 0, true))).isTrue();
        });
    }

    @Test
    void aFrozenRowHeaderEndsOnTheSameWholeRowAsTheTable() throws Exception {
        WholeRowScrollPane scroll = laidOut(40, 230);
        SwingUtilities.invokeAndWait(() -> {
            JTable frozen = new JTable(new DefaultTableModel(40, 1));
            frozen.setRowHeight(ROW_HEIGHT);
            scroll.setRowHeaderView(frozen);
            scroll.doLayout();

            assertThat(scroll.getRowHeader().getHeight()).isEqualTo(scroll.getViewport().getHeight());
            assertThat(scroll.getRowHeader().getHeight() % ROW_HEIGHT).isZero();
        });
    }

    private static WholeRowScrollPane laidOut(int rows, int height) throws Exception {
        JTable table = new JTable(new DefaultTableModel(rows, 2));
        table.setRowHeight(ROW_HEIGHT);
        WholeRowScrollPane scroll = new WholeRowScrollPane(table);
        scroll.setColumnHeaderView(null);
        SwingUtilities.invokeAndWait(() -> {
            scroll.setSize(300, height);
            scroll.doLayout();
        });
        return scroll;
    }
}
