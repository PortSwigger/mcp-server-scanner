package com.mcpscanner.testutil;

import java.awt.Component;
import java.awt.Container;

public final class OffscreenLayout {

    private static final int PASSES = 3;

    private OffscreenLayout() {
    }

    public static <T extends Component> T layOut(T component, int width, int height) {
        if (!component.isDisplayable()) {
            component.addNotify();
        }
        component.setSize(width, height);
        for (int pass = 0; pass < PASSES; pass++) {
            invalidateTree(component);
            layOutTree(component);
        }
        return component;
    }

    private static void invalidateTree(Component component) {
        component.invalidate();
        if (component instanceof Container container) {
            for (Component child : container.getComponents()) {
                invalidateTree(child);
            }
        }
    }

    private static void layOutTree(Component component) {
        if (component instanceof Container container) {
            container.doLayout();
            for (Component child : container.getComponents()) {
                layOutTree(child);
            }
        }
    }
}
