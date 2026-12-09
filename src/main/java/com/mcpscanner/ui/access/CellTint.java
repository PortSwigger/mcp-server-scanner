package com.mcpscanner.ui.access;

import com.mcpscanner.ui.widgets.Contrast;

import java.awt.Color;

final class CellTint {

    private static final double TINT = 0.28;

    private CellTint() {
    }

    static Color background(Color base, Color accent) {
        return Contrast.blend(base, accent, TINT);
    }

    static Color foreground(Color accent, Color background) {
        return Contrast.readableOn(accent, background);
    }
}
