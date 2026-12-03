package com.mcpscanner.ui.widgets;

import javax.swing.JComboBox;
import javax.swing.SwingUtilities;
import javax.swing.UIManager;
import javax.swing.event.PopupMenuEvent;
import javax.swing.event.PopupMenuListener;
import javax.swing.plaf.basic.ComboPopup;
import java.awt.Dimension;
import java.util.Objects;

public class SelectionSizedComboBox<E> extends JComboBox<E> {

    public static final int MIN_WIDTH = 90;
    private static final int FALLBACK_SCROLL_BAR_WIDTH = 16;

    private String description;
    private boolean sizingPopup;

    public SelectionSizedComboBox() {
        setRenderer(new ShownNameRenderer());
        addPopupMenuListener(new PopupSizing());
    }

    public final void describe(String text) {
        description = text;
        showSelection();
    }

    @Override
    public Dimension getPreferredSize() {
        Dimension size = super.getPreferredSize();
        return new Dimension(Math.max(MIN_WIDTH, size.width), size.height);
    }

    @Override
    public Dimension getSize() {
        Dimension size = super.getSize();
        if (sizingPopup) {
            size.width = Math.max(size.width, popupWidth());
        }
        return size;
    }

    @Override
    protected void selectedItemChanged() {
        super.selectedItemChanged();
        showSelection();
    }

    private void showSelection() {
        E selected = selectedItem();
        setPrototypeDisplayValue(selected);
        String name = selected == null ? "" : String.valueOf(selected);
        Tooltips.set(this, ShownName.tooltip(this, name, Objects.requireNonNullElse(description, "")));
    }

    @SuppressWarnings("unchecked")
    private E selectedItem() {
        return (E) getSelectedItem();
    }

    private int popupWidth() {
        return ((ComboPopup) getUI().getAccessibleChild(this, 0)).getList().getPreferredSize().width
                + Objects.requireNonNullElse((Integer) UIManager.get("ScrollBar.width"), FALLBACK_SCROLL_BAR_WIDTH);
    }

    private final class PopupSizing implements PopupMenuListener {

        @Override
        public void popupMenuWillBecomeVisible(PopupMenuEvent event) {
            sizingPopup = true;
            SwingUtilities.invokeLater(() -> sizingPopup = false);
        }

        @Override
        public void popupMenuWillBecomeInvisible(PopupMenuEvent event) {
            sizingPopup = false;
        }

        @Override
        public void popupMenuCanceled(PopupMenuEvent event) {
            sizingPopup = false;
        }
    }
}
