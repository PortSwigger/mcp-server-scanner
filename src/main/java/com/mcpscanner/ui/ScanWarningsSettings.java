package com.mcpscanner.ui;

import com.mcpscanner.config.ExtensionConfigStore;
import com.mcpscanner.ui.widgets.Plurals;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;

import javax.swing.JButton;
import javax.swing.JLabel;

final class ScanWarningsSettings {

    static final String LABEL = "Scan warnings";
    static final String EXPLANATION = "Scanning tools not marked read-only can change data, so the extension "
            + "asks first. Reset to ask again on servers where you chose \"Don't ask again\".";
    static final String RESET = "Reset “Don't ask again”";

    private final ExtensionConfigStore configStore;
    private final JButton resetButton = SwingHtmlGuard.button(RESET);
    private final JLabel status = SwingHtmlGuard.label(" ");

    ScanWarningsSettings(ExtensionConfigStore configStore) {
        this.configStore = configStore;
        resetButton.addActionListener(event -> reset());
    }

    JButton resetButton() {
        return resetButton;
    }

    JLabel status() {
        return status;
    }

    private void reset() {
        int cleared = configStore.clearDontAskAgainForAllServers();
        status.setText(cleared == 0
                ? "No server had “Don't ask again” set."
                : "Scan warnings turned back on for " + Plurals.count(cleared, "server") + ".");
    }
}
