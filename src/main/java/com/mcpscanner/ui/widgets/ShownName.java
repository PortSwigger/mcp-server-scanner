package com.mcpscanner.ui.widgets;

import javax.swing.JComponent;

public final class ShownName {

    public static final int MAX_WIDTH = 180;

    private ShownName() {
    }

    public static String fit(JComponent component, String name) {
        return MiddleEllipsis.fit(name, component.getFontMetrics(component.getFont()), MAX_WIDTH);
    }

    public static boolean shortened(JComponent component, String name) {
        return !fit(component, name).equals(name);
    }

    public static String tooltip(JComponent component, String name, String description) {
        return shortened(component, name) ? name + ". " + description : description;
    }
}
