package com.mcpscanner.ui;

import com.mcpscanner.config.ExtensionConfigStore;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;

import javax.swing.JButton;
import javax.swing.JLabel;

final class UserDefaultsSettings {

    static final String LABEL = "Defaults for new projects";
    private static final String EXPLANATION = "Save as my defaults: new projects start with this project's "
            + "settings, except server, user, credential and OAuth settings and risky opt-ins. Reset affects only "
            + "new projects.";
    static final String SAVE = "Save as my defaults";
    static final String RESET = "Reset my defaults";
    static final String SAVED = "Saved. New projects start with these settings.";
    static final String CLEARED = "Your defaults are cleared. New projects start from the built-in defaults.";

    private final ExtensionConfigStore configStore;
    private final JButton saveButton = SwingHtmlGuard.button(SAVE);
    private final JButton resetButton = SwingHtmlGuard.button(RESET);
    private final JLabel status = SwingHtmlGuard.label(" ");

    UserDefaultsSettings(ExtensionConfigStore configStore) {
        this.configStore = configStore;
        saveButton.addActionListener(event -> save());
        resetButton.addActionListener(event -> reset());
    }

    String explanation() {
        return EXPLANATION;
    }

    JButton saveButton() {
        return saveButton;
    }

    JButton resetButton() {
        return resetButton;
    }

    JLabel status() {
        return status;
    }

    private void save() {
        configStore.saveAsUserDefaults();
        status.setText(SAVED);
    }

    private void reset() {
        configStore.resetUserDefaults();
        status.setText(CLEARED);
    }
}
