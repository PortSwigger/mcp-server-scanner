package com.mcpscanner.ui.widgets;

import javax.swing.DefaultListCellRenderer;
import javax.swing.JLabel;
import javax.swing.JList;
import java.awt.Component;

final class ShownNameRenderer extends DefaultListCellRenderer {

    ShownNameRenderer() {
        SwingHtmlGuard.disableHtml(this);
    }

    @Override
    public Component getListCellRendererComponent(JList<?> list, Object value, int index, boolean selected,
                                                  boolean focused) {
        JLabel label = (JLabel) super.getListCellRendererComponent(list, value, index, selected, focused);
        if (index < 0 && value != null) {
            label.setText(ShownName.fit(label, String.valueOf(value)));
        }
        return label;
    }
}
