package com.mcpscanner.ui.access;

import javax.swing.Icon;
import java.awt.BasicStroke;
import java.awt.Component;
import java.awt.Graphics;
import java.awt.Graphics2D;
import java.awt.RenderingHints;
import java.awt.geom.Arc2D;
import java.awt.geom.Ellipse2D;
import java.awt.geom.Line2D;

final class CellSymbolIcon implements Icon {

    private static final int SIZE = 12;
    private static final float STROKE = 1.5f;
    private static final double INSET = STROKE / 2;

    private final CellSymbol symbol;

    CellSymbolIcon(CellSymbol symbol) {
        this.symbol = symbol;
    }

    CellSymbol symbol() {
        return symbol;
    }

    @Override
    public void paintIcon(Component component, Graphics graphics, int x, int y) {
        Graphics2D g2 = (Graphics2D) graphics.create();
        try {
            g2.setRenderingHint(RenderingHints.KEY_ANTIALIASING, RenderingHints.VALUE_ANTIALIAS_ON);
            g2.setStroke(new BasicStroke(STROKE));
            g2.setColor(component.getForeground());
            g2.translate(x, y);
            paint(g2);
        } finally {
            g2.dispose();
        }
    }

    private void paint(Graphics2D g2) {
        double diameter = SIZE - STROKE;
        Ellipse2D circle = new Ellipse2D.Double(INSET, INSET, diameter, diameter);
        switch (symbol) {
            case FULL -> {
                g2.fill(circle);
                g2.draw(circle);
            }
            case HALF -> {
                g2.fill(new Arc2D.Double(INSET, INSET, diameter, diameter, 90, 180, Arc2D.PIE));
                g2.draw(circle);
            }
            case EMPTY -> g2.draw(circle);
            case DASH -> g2.draw(new Line2D.Double(2, SIZE / 2.0, SIZE - 2, SIZE / 2.0));
        }
    }

    @Override
    public int getIconWidth() {
        return SIZE;
    }

    @Override
    public int getIconHeight() {
        return SIZE;
    }
}
