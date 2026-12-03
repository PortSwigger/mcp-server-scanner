package com.mcpscanner.ui.access;

import com.mcpscanner.ui.widgets.MiddleEllipsis;
import com.mcpscanner.access.AccessResult;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.ui.widgets.DotIcon;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.ThemeColors;
import com.mcpscanner.ui.widgets.Tooltips;

import javax.swing.BorderFactory;
import javax.swing.JTable;
import javax.swing.SwingConstants;
import javax.swing.table.DefaultTableCellRenderer;
import java.awt.Color;
import java.awt.Component;
import java.awt.Insets;

final class AccessCellRenderer extends DefaultTableCellRenderer {

    private static final int BASELINE_DIVIDER = 2;

    private final AccessTableModel model;

    AccessCellRenderer(AccessTableModel model) {
        this.model = model;
        SwingHtmlGuard.disableHtml(this);
    }

    @Override
    public Component getTableCellRendererComponent(JTable table, Object value, boolean selected, boolean focused,
                                                   int row, int column) {
        int modelRow = table.convertRowIndexToModel(row);
        AccessColumn accessColumn = model.columnAt(table.convertColumnIndexToModel(column));
        setBackground(null);
        setForeground(null);
        super.getTableCellRendererComponent(table, "", selected, focused, row, column);
        setIcon(null);
        setHorizontalAlignment(SwingConstants.LEADING);
        Tooltips.set(this, null);
        if (accessColumn instanceof AccessColumn.Result) {
            showResult(model.resultAt(modelRow), selected);
        } else if (accessColumn instanceof AccessColumn.Item) {
            showItem(AccessCellText.item(((AccessRow) value).item()), table.getColumnModel().getColumn(column).getWidth());
        } else if (accessColumn.angled()) {
            showSymbol(AccessCellView.of((AccessRow) value, accessColumn), selected);
            divideBaseline(accessColumn);
        }
        return this;
    }

    private void showItem(String item, int columnWidth) {
        Insets insets = getInsets();
        int room = columnWidth - insets.left - insets.right;
        setText(room > 0 ? MiddleEllipsis.fit(item, getFontMetrics(getFont()), room) : item);
        Tooltips.set(this, item);
    }

    private void showResult(AccessResult result, boolean selected) {
        setText(result.label());
        CellTone.of(result).accent().ifPresent(accent -> setIcon(new DotIcon(() -> accent)));
        if (!selected && !result.problem()) {
            setForeground(ThemeColors.muted());
        }
        setIconTextGap(6);
    }

    private void showSymbol(AccessCellView view, boolean selected) {
        setIcon(new CellSymbolIcon(view.symbol()));
        setHorizontalAlignment(SwingConstants.CENTER);
        Tooltips.set(this, view.words());
        if (selected) {
            return;
        }
        Color base = getBackground();
        view.tone().accent().ifPresentOrElse(accent -> {
            setBackground(CellTint.background(base, accent));
            setForeground(CellTint.foreground(accent, getBackground()));
        }, () -> setForeground(ThemeColors.muted()));
    }

    private void divideBaseline(AccessColumn column) {
        if (column instanceof AccessColumn.Identity identity && identity.baseline()) {
            setBorder(BorderFactory.createCompoundBorder(
                    BorderFactory.createMatteBorder(0, 0, 0, BASELINE_DIVIDER, ThemeColors.separator()), getBorder()));
        }
    }
}
