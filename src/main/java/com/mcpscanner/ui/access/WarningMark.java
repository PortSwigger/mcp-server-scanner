package com.mcpscanner.ui.access;

import com.mcpscanner.ui.widgets.Contrast;
import com.mcpscanner.ui.widgets.ThemeColors;

import java.awt.BasicStroke;
import java.awt.Color;
import java.awt.Graphics2D;
import java.awt.Polygon;
import java.awt.RenderingHints;

final class WarningMark {

    static final int SIZE = 12;

    private WarningMark() {
    }

    static void paint(Graphics2D graphics, int left, int top, Color background) {
        Graphics2D mark = (Graphics2D) graphics.create();
        try {
            mark.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            Polygon triangle = new Polygon(new int[]{left + SIZE / 2, left + SIZE, left},
                    new int[]{top, top + SIZE, top + SIZE}, 3);
            Color fill = Contrast.readableOn(ThemeColors.warning(), background);
            mark.setColor(fill);
            mark.fill(triangle);
            mark.setColor(Contrast.readableOn(Color.BLACK, fill));
            mark.setStroke(new BasicStroke(1.6f, BasicStroke.CAP_ROUND, BasicStroke.JOIN_ROUND));
            int centre = left + SIZE / 2;
            mark.drawLine(centre, top + 4, centre, top + SIZE - 5);
            mark.drawLine(centre, top + SIZE - 2, centre, top + SIZE - 2);
        } finally {
            mark.dispose();
        }
    }
}
