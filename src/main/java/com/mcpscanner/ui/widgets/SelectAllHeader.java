package com.mcpscanner.ui.widgets;

import javax.swing.AbstractAction;
import javax.swing.BorderFactory;
import javax.swing.JCheckBox;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JTable;
import javax.swing.KeyStroke;
import javax.swing.SwingConstants;
import javax.swing.UIManager;
import javax.swing.border.Border;
import javax.swing.event.TableColumnModelEvent;
import javax.swing.event.TableColumnModelListener;
import javax.swing.event.TableModelEvent;
import javax.swing.event.ChangeEvent;
import javax.swing.event.ListSelectionEvent;
import javax.swing.table.JTableHeader;
import javax.swing.table.TableModel;
import javax.swing.table.TableCellRenderer;
import java.awt.BorderLayout;
import java.awt.Color;
import java.awt.Component;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.event.ActionEvent;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.awt.event.KeyEvent;
import java.awt.event.MouseAdapter;
import java.awt.event.MouseEvent;
import java.util.Collections;
import java.util.Optional;
import java.util.stream.IntStream;

public final class SelectAllHeader {

    public static final int COLUMN_WIDTH = 56;

    public enum State { NONE, PARTIAL, ALL }

    private static final String TOGGLE_ACTION = "toggleAllTicks";
    private static final int FOCUS_BORDER_WIDTH = 2;

    private final JTable table;
    private final TableModel model;
    private final int column;
    private final String plural;
    private final String purpose;
    private final Renderer renderer = new Renderer();
    private boolean enabled = true;

    public SelectAllHeader(JTable table, TableModel model, int column, String plural) {
        this(table, model, column, plural, "for scanning");
    }

    public SelectAllHeader(JTable table, TableModel model, int column, String plural, String purpose) {
        this.table = table;
        this.model = model;
        this.column = column;
        this.plural = plural;
        this.purpose = purpose;
    }

    public void install() {
        JTableHeader header = table.getTableHeader();
        applyRenderer();
        table.getColumnModel().addColumnModelListener(new RendererKeeper());
        header.addMouseListener(new ClickListener());
        installKeyboardToggle(header);
        installFocusRepaint(header);
        header.getAccessibleContext().setAccessibleName("Tick all " + plural + " " + purpose);
        installRefreshTriggers();
        refresh();
    }

    private void applyRenderer() {
        Collections.list(table.getColumnModel().getColumns()).stream()
                .filter(tableColumn -> tableColumn.getModelIndex() == column)
                .forEach(tableColumn -> tableColumn.setHeaderRenderer(renderer));
    }

    private void installKeyboardToggle(JTableHeader header) {
        header.setFocusable(true);
        header.getInputMap(JComponent.WHEN_FOCUSED).put(KeyStroke.getKeyStroke(KeyEvent.VK_SPACE, 0), TOGGLE_ACTION);
        header.getActionMap().put(TOGGLE_ACTION, new AbstractAction() {
            @Override
            public void actionPerformed(ActionEvent event) {
                toggle();
            }
        });
    }

    private static void installFocusRepaint(JTableHeader header) {
        header.addFocusListener(new FocusAdapter() {
            @Override
            public void focusGained(FocusEvent event) {
                header.repaint();
            }

            @Override
            public void focusLost(FocusEvent event) {
                header.repaint();
            }
        });
    }

    private void installRefreshTriggers() {
        Optional.ofNullable(table.getRowSorter()).ifPresent(sorter -> sorter.addRowSorterListener(event -> refresh()));
        model.addTableModelListener(event -> {
            if (touchesTickColumn(event)) {
                refresh();
            }
        });
    }

    private boolean touchesTickColumn(TableModelEvent event) {
        boolean rowUpdate = event.getType() == TableModelEvent.UPDATE && event.getLastRow() != Integer.MAX_VALUE;
        return rowUpdate && (event.getColumn() == column || event.getColumn() == TableModelEvent.ALL_COLUMNS);
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public void toggle() {
        if (!enabled) {
            return;
        }
        boolean ticked = state() != State.ALL;
        for (int modelRow : visibleModelRows()) {
            model.setValueAt(ticked, modelRow, column);
        }
    }

    public State state() {
        int[] visible = visibleModelRows();
        long ticked = java.util.Arrays.stream(visible).filter(this::isTicked).count();
        if (ticked == 0) {
            return State.NONE;
        }
        return ticked == visible.length ? State.ALL : State.PARTIAL;
    }

    private int[] visibleModelRows() {
        return IntStream.range(0, table.getRowCount())
                .map(table::convertRowIndexToModel)
                .filter(modelRow -> model.isCellEditable(modelRow, column))
                .toArray();
    }

    private boolean isTicked(int modelRow) {
        return Boolean.TRUE.equals(model.getValueAt(modelRow, column));
    }

    public void refresh() {
        JTableHeader header = table.getTableHeader();
        header.getAccessibleContext().setAccessibleDescription(describe(state(), "press Space to"));
        header.repaint();
    }

    private String describe(State state, String gesture) {
        return switch (state) {
            case ALL -> "All shown " + plural + " ticked — " + gesture + " untick them";
            case NONE -> "No shown " + plural + " ticked — " + gesture + " tick them all";
            case PARTIAL -> "Some shown " + plural + " ticked — " + gesture + " tick them all";
        };
    }

    private boolean isSelectColumn(int viewColumn) {
        return viewColumn >= 0
                && table.convertColumnIndexToModel(viewColumn) == column;
    }

    private final class RendererKeeper implements TableColumnModelListener {
        @Override
        public void columnAdded(TableColumnModelEvent event) {
            applyRenderer();
        }

        @Override
        public void columnRemoved(TableColumnModelEvent event) {
        }

        @Override
        public void columnMoved(TableColumnModelEvent event) {
        }

        @Override
        public void columnMarginChanged(ChangeEvent event) {
        }

        @Override
        public void columnSelectionChanged(ListSelectionEvent event) {
        }
    }

    private final class ClickListener extends MouseAdapter {
        @Override
        public void mouseClicked(MouseEvent event) {
            if (isSelectColumn(table.getTableHeader().columnAtPoint(event.getPoint()))) {
                toggle();
            }
        }
    }

    private final class Renderer implements TableCellRenderer {
        @Override
        public Component getTableCellRendererComponent(JTable table, Object value, boolean isSelected,
                                                       boolean hasFocus, int row, int column) {
            JTableHeader header = table.getTableHeader();
            HeaderCell cell = new HeaderCell(state(), header.isFocusOwner());
            cell.setBackground(header.getBackground());
            cell.setForeground(header.getForeground());
            Tooltips.set(cell, describe(state(), "click or press Space to"));
            return cell;
        }
    }

    private static final class HeaderCell extends JPanel {
        private final State state;
        private final JCheckBox box = new JCheckBox();

        HeaderCell(State state, boolean focused) {
            super(new BorderLayout());
            this.state = state;
            setOpaque(true);
            setBorder(focused ? focusBorder() : separatorBorder());
            box.setHorizontalAlignment(SwingConstants.CENTER);
            box.setOpaque(false);
            box.setSelected(state == State.ALL);
            add(box, BorderLayout.SOUTH);
        }

        @Override
        public void paint(Graphics g) {
            super.paint(g);
            if (state != State.PARTIAL) {
                return;
            }
            Graphics2D g2 = (Graphics2D) g.create();
            try {
                g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
                g2.setColor(getForeground());
                int dashWidth = Math.max(8, getWidth() / 4);
                g2.fillRect((getWidth() - dashWidth) / 2, box.getY() + box.getHeight() / 2 - 1, dashWidth, 2);
            } finally {
                g2.dispose();
            }
        }

        private static Border focusBorder() {
            Color focus = UIManager.getColor("Component.focusColor");
            return BorderFactory.createLineBorder(focus != null ? focus : ThemeColors.muted(), FOCUS_BORDER_WIDTH);
        }

        private static Border separatorBorder() {
            return BorderFactory.createMatteBorder(0, 0, 1, 1, separatorColor());
        }

        private static Color separatorColor() {
            Color color = UIManager.getColor("TableHeader.bottomSeparatorColor");
            if (color != null) {
                return color;
            }
            Color fallback = UIManager.getColor("Separator.foreground");
            return fallback != null ? fallback : ThemeColors.muted();
        }
    }
}
