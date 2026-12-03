package com.mcpscanner.ui.access;

import com.mcpscanner.ui.widgets.MiddleEllipsis;
import com.mcpscanner.ui.widgets.ThemeColors;
import com.mcpscanner.ui.widgets.Tooltips;

import javax.swing.JLabel;
import javax.swing.JTable;
import javax.swing.SwingConstants;
import javax.swing.table.JTableHeader;
import javax.swing.table.TableCellRenderer;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.FontMetrics;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.Rectangle;
import java.awt.RenderingHints;
import java.awt.Toolkit;
import java.awt.event.MouseEvent;
import java.util.Map;

final class AngledHeader extends JTableHeader {

    private static final double ANGLE = -Math.PI / 4;
    private static final double SLOPE = Math.sqrt(0.5);
    private static final int PADDING = 6;
    private static final int MARK_GAP = 3;
    static final int LABEL_CAP = 150;

    private final AccessTableModel model;

    AngledHeader(JTable table, AccessTableModel model) {
        super(table.getColumnModel());
        this.model = model;
        setTable(table);
        setReorderingAllowed(false);
    }

    @Override
    public void updateUI() {
        super.updateUI();
        TableCellRenderer standard = createDefaultRenderer();
        setDefaultRenderer((owner, value, selected, focused, row, column) -> blankWhenAngled(
                standard.getTableCellRendererComponent(owner, value, selected, focused, row, column), column));
    }

    int overhang() {
        int rightmost = 0;
        int angledEnd = 0;
        for (int column = 0; column < getColumnModel().getColumnCount(); column++) {
            Rectangle cell = getHeaderRect(column);
            AccessColumn accessColumn = columnAt(column);
            if (accessColumn.angled()) {
                angledEnd = Math.max(angledEnd, labelStart(cell) + run(column));
                rightmost = cell.x + cell.width;
            }
        }
        return Math.max(0, angledEnd - rightmost);
    }

    Rectangle labelBounds(int column) {
        Rectangle cell = getHeaderRect(column);
        int run = run(column);
        int bottom = base(cell);
        int top = bottom - rise(column) - getFontMetrics(getFont()).getHeight();
        return new Rectangle(cell.x, top, labelStart(cell) - cell.x + run, bottom - top);
    }

    String shownLabel(int column) {
        return MiddleEllipsis.fit(columnAt(column).headerText(), getFontMetrics(getFont()), LABEL_CAP);
    }

    boolean marked(int column) {
        return columnAt(column).flagged();
    }

    @Override
    public Dimension getPreferredSize() {
        Dimension size = super.getPreferredSize();
        int rise = 0;
        for (int column = 0; column < getColumnModel().getColumnCount(); column++) {
            rise = Math.max(rise, columnAt(column).angled() ? rise(column) : 0);
        }
        size.height = Math.max(size.height, rise + getFontMetrics(getFont()).getHeight() + PADDING);
        return size;
    }

    @Override
    public String getToolTipText(MouseEvent event) {
        int column = columnAtPoint(event.getPoint());
        if (column < 0 || !columnAt(column).angled()) {
            return null;
        }
        AccessColumn accessColumn = columnAt(column);
        return Tooltips.text(accessColumn.note().map(note -> accessColumn.title() + ". " + note)
                .orElse(accessColumn.title()));
    }

    @Override
    protected void paintComponent(Graphics graphics) {
        super.paintComponent(graphics);
        Graphics2D g2 = (Graphics2D) graphics.create();
        try {
            smoothText(g2);
            for (int column = 0; column < getColumnModel().getColumnCount(); column++) {
                if (columnAt(column).angled()) {
                    paintLabel(g2, column);
                }
            }
        } finally {
            g2.dispose();
        }
    }

    private void paintLabel(Graphics2D graphics, int column) {
        Rectangle cell = getHeaderRect(column);
        FontMetrics metrics = graphics.getFontMetrics(getFont());
        if (marked(column)) {
            WarningMark.paint(graphics, labelStart(cell) - WarningMark.SIZE / 2, base(cell) - WarningMark.SIZE,
                    getBackground());
        }
        Graphics2D label = (Graphics2D) graphics.create();
        try {
            label.setFont(getFont());
            label.setColor(getForeground());
            label.translate(labelStart(cell), base(cell) - lift(column));
            label.rotate(ANGLE);
            label.drawString(shownLabel(column), 0, -metrics.getDescent());
        } finally {
            label.dispose();
        }
    }

    private int run(int column) {
        return (int) Math.ceil(getFontMetrics(getFont()).stringWidth(shownLabel(column)) * SLOPE);
    }

    private int rise(int column) {
        return run(column) + lift(column);
    }

    private int lift(int column) {
        return marked(column) ? WarningMark.SIZE + MARK_GAP : 0;
    }

    private static int base(Rectangle cell) {
        return cell.y + cell.height - PADDING;
    }

    private static int labelStart(Rectangle cell) {
        return cell.x + cell.width / 2;
    }

    private AccessColumn columnAt(int viewColumn) {
        return model.columnAt(getColumnModel().getColumn(viewColumn).getModelIndex());
    }

    private Component blankWhenAngled(Component rendered, int viewColumn) {
        if (rendered instanceof JLabel label) {
            label.setVerticalAlignment(SwingConstants.BOTTOM);
            label.setHorizontalAlignment(SwingConstants.LEADING);
            if (viewColumn >= 0 && model != null && columnAt(viewColumn).angled()) {
                label.setText("");
                label.setBorder(new BottomTickBorder(ThemeColors.separator()));
            }
        }
        return rendered;
    }

    private static void smoothText(Graphics2D graphics) {
        Object hints = Toolkit.getDefaultToolkit().getDesktopProperty("awt.font.desktophints");
        if (hints instanceof Map<?, ?> desktop) {
            desktop.forEach((key, value) -> graphics.setRenderingHint((RenderingHints.Key) key, value));
        } else {
            graphics.setRenderingHint(RenderingHints.KEY_TEXT_ANTIALIASING, RenderingHints.VALUE_TEXT_ANTIALIAS_ON);
        }
    }
}
