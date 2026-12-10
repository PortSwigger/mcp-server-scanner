package com.mcpscanner.ui;

import com.mcpscanner.ui.widgets.DialogOwner;

import java.awt.Component;

public interface BurpNetworkingPrompt {

    static BurpNetworkingPrompt modal(DialogOwner owner) {
        return new ModalBurpNetworkingPrompt(owner);
    }

    boolean offerToTurnOff(Component parent);

    void withdraw();
}
