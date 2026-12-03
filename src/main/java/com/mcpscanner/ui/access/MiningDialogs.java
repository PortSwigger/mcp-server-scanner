package com.mcpscanner.ui.access;

import com.mcpscanner.identity.EnteredValue;
import com.mcpscanner.ui.widgets.DialogOwner;

import java.awt.Component;
import java.util.Optional;

public interface MiningDialogs {

    static MiningDialogs modal(DialogOwner owner) {
        return new ModalMiningDialogs(owner);
    }

    MineFirstChoice mineFirst(Component parent, CollectingPlan plan);

    boolean confirmMining(Component parent, CollectingPlan plan);

    ClearChoice clearMined(Component parent, ClearCounts counts);

    Optional<EnteredValue> enterValue(Component parent, String userName, Optional<EnteredValue> current);
}
