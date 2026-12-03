package com.mcpscanner.ui.identities;

import com.mcpscanner.ui.widgets.dialog.DialogShell;

import java.util.Map;
import java.util.function.Supplier;

public final class IdentityDialogScenes {

    private IdentityDialogScenes() {
    }

    public static Map<String, Supplier<DialogShell<?>>> scenes() {
        return Map.of("reconnect", () -> ReconnectDialog.shell("bob", "alice"));
    }
}
