package com.mcpscanner.ui;

import com.mcpscanner.ui.widgets.DialogOwner;
import com.mcpscanner.ui.widgets.Edt;
import com.mcpscanner.ui.widgets.dialog.DialogShell;

import java.awt.Component;
import java.util.Objects;
import java.util.Optional;

final class ModalBurpNetworkingPrompt implements BurpNetworkingPrompt {

    private final DialogOwner owner;
    private Optional<DialogShell<Boolean>> asking = Optional.empty();

    ModalBurpNetworkingPrompt(DialogOwner owner) {
        this.owner = Objects.requireNonNull(owner, "owner");
    }

    @Override
    public boolean offerToTurnOff(Component parent) {
        DialogShell<Boolean> shell = BurpNetworkingDialog.shell();
        asking = Optional.of(shell);
        try {
            return shell.ask(owner, parent);
        } finally {
            asking = Optional.empty();
        }
    }

    @Override
    public void withdraw() {
        Edt.run(() -> asking.ifPresent(DialogShell::withdraw));
    }
}
