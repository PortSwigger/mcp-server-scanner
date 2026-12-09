package com.mcpscanner.ui.access;

import javax.swing.border.AbstractBorder;
import java.awt.Color;
import java.awt.Component;
import java.awt.Graphics;
import java.awt.Insets;

final class BottomTickBorder extends AbstractBorder {

    static final int TICK = 16;

    private final Color colour;

    BottomTickBorder(Color colour) {
        this.colour = colour;
    }

    @Override
    public void paintBorder(Component component, Graphics graphics, int x, int y, int width, int height) {
        graphics.setColor(colour);
        graphics.drawLine(x, y + height - 1, x + width - 1, y + height - 1);
        graphics.drawLine(x + width - 1, y + height - TICK, x + width - 1, y + height - 1);
    }

    @Override
    public Insets getBorderInsets(Component component) {
        return new Insets(0, 0, 1, 1);
    }
}
