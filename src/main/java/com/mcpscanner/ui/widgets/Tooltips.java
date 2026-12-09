package com.mcpscanner.ui.widgets;

import javax.swing.JComponent;

public final class Tooltips {

    private static final TooltipText FORMAT = new TooltipText();

    private Tooltips() {
    }

    public static void set(JComponent component, String text) {
        component.setToolTipText(text(text));
    }

    public static String text(String text) {
        return FORMAT.of(text);
    }
}
