package com.mcpscanner.ui.access;

import com.mcpscanner.identity.EnteredValue;
import com.mcpscanner.ui.widgets.DialogOwner;

import java.awt.Component;
import java.util.Objects;
import java.util.Optional;

final class ModalMiningDialogs implements MiningDialogs {

    private final DialogOwner owner;

    ModalMiningDialogs(DialogOwner owner) {
        this.owner = Objects.requireNonNull(owner, "owner");
    }

    @Override
    public MineFirstChoice mineFirst(Component parent, CollectingPlan plan) {
        return CollectFirstDialog.shell(plan).ask(owner, parent);
    }

    @Override
    public boolean confirmMining(Component parent, CollectingPlan plan) {
        return CollectIdsDialog.shell(plan).ask(owner, parent);
    }

    @Override
    public ClearChoice clearMined(Component parent, ClearCounts counts) {
        return ClearIdsDialog.shell(counts).ask(owner, parent);
    }

    @Override
    public Optional<EnteredValue> enterValue(Component parent, String userName, Optional<EnteredValue> current) {
        return ValueDialog.shell(userName, current).ask(owner, parent);
    }
}
