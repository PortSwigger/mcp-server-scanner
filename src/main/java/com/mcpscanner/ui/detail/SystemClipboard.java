package com.mcpscanner.ui.detail;

import java.awt.Toolkit;
import java.awt.datatransfer.StringSelection;

public final class SystemClipboard {

    private SystemClipboard() {
    }

    public static void copy(String text) {
        Toolkit.getDefaultToolkit().getSystemClipboard().setContents(new StringSelection(text), null);
    }
}
