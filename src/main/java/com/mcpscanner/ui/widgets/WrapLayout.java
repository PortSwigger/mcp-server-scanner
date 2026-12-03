package com.mcpscanner.ui.widgets;

import java.awt.Component;
import java.awt.Container;
import java.awt.Dimension;
import java.awt.FlowLayout;
import java.awt.Insets;
import java.util.function.Consumer;

import javax.swing.JComponent;
import javax.swing.SwingUtilities;

public final class WrapLayout extends FlowLayout {

    private final Consumer<Container> relayout;
    private int laidOutHeight = -1;

    public WrapLayout(int align, int hgap, int vgap) {
        this(align, hgap, vgap, target -> SwingUtilities.invokeLater(() -> revalidate(target)));
    }

    WrapLayout(int align, int hgap, int vgap, Consumer<Container> relayout) {
        super(align, hgap, vgap);
        this.relayout = relayout;
    }

    @Override
    public void layoutContainer(Container target) {
        super.layoutContainer(target);
        int needed = preferredLayoutSize(target).height;
        if (needed != laidOutHeight) {
            laidOutHeight = needed;
            relayout.accept(target);
        }
    }

    private static void revalidate(Container target) {
        if (target instanceof JComponent component) {
            component.revalidate();
        } else {
            target.invalidate();
        }
    }

    @Override
    public Dimension preferredLayoutSize(Container target) {
        return wrappedSize(target, true);
    }

    @Override
    public Dimension minimumLayoutSize(Container target) {
        Dimension minimum = wrappedSize(target, false);
        minimum.width -= getHgap() + 1;
        return minimum;
    }

    private Dimension wrappedSize(Container target, boolean preferred) {
        synchronized (target.getTreeLock()) {
            Insets insets = target.getInsets();
            int available = availableWidth(target) - insets.left - insets.right - getHgap() * 2;
            Dimension total = rowsSize(target, available, preferred);
            total.width += insets.left + insets.right + getHgap() * 2;
            total.height += insets.top + insets.bottom + getVgap() * 2;
            return total;
        }
    }

    private Dimension rowsSize(Container target, int available, boolean preferred) {
        Dimension total = new Dimension(0, 0);
        int rowWidth = 0;
        int rowHeight = 0;
        for (Component component : target.getComponents()) {
            if (!component.isVisible()) {
                continue;
            }
            Dimension size = preferred ? component.getPreferredSize() : component.getMinimumSize();
            if (rowWidth + size.width > available && rowWidth > 0) {
                addRow(total, rowWidth, rowHeight);
                rowWidth = 0;
                rowHeight = 0;
            }
            rowWidth += (rowWidth == 0 ? 0 : getHgap()) + size.width;
            rowHeight = Math.max(rowHeight, size.height);
        }
        addRow(total, rowWidth, rowHeight);
        return total;
    }

    private static int availableWidth(Container target) {
        int available = target.getWidth() > 0 ? target.getWidth() : Integer.MAX_VALUE;
        int enclosingInsets = 0;
        for (Container ancestor = target.getParent(); ancestor != null; ancestor = ancestor.getParent()) {
            Insets insets = ancestor.getInsets();
            enclosingInsets += insets.left + insets.right;
            if (ancestor.getWidth() > 0) {
                available = Math.min(available, ancestor.getWidth() - enclosingInsets);
            }
        }
        return available;
    }

    private void addRow(Dimension total, int rowWidth, int rowHeight) {
        total.width = Math.max(total.width, rowWidth);
        if (total.height > 0) {
            total.height += getVgap();
        }
        total.height += rowHeight;
    }
}
