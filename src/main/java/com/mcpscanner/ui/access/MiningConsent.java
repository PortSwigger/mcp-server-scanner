package com.mcpscanner.ui.access;

import com.mcpscanner.access.mining.AccessMining;
import com.mcpscanner.access.mining.MiningSelection;

import java.awt.Component;
import java.util.Optional;
import java.util.Set;

final class MiningConsent {

    private final AccessMining mining;
    private final MiningDialogs dialogs;
    private final MiningSelection selection;
    private Optional<Consent> given = Optional.empty();

    MiningConsent(AccessMining mining, MiningDialogs dialogs, MiningSelection selection) {
        this.mining = mining;
        this.dialogs = dialogs;
        this.selection = selection;
    }

    boolean confirmMining(Component parent) {
        ToolsToCall tools = toolsToCall();
        if (tools.writes() && !dialogs.confirmMining(parent, plan(tools))) {
            return false;
        }
        record(tools);
        return true;
    }

    MineFirstChoice mineFirst(Component parent) {
        ToolsToCall tools = toolsToCall();
        MineFirstChoice choice = dialogs.mineFirst(parent, plan(tools));
        if (choice == MineFirstChoice.MINE) {
            record(tools);
        }
        return choice;
    }

    private CollectingPlan plan(ToolsToCall tools) {
        return new CollectingPlan(tools, mining.callerNames(), mining.preferences().passes());
    }

    ToolsToCall toolsToCall() {
        return ToolsToCall.of(mining.tools().stream().filter(selection::callsTool).toList());
    }

    Set<String> takeConsentedWriteTools() {
        Set<String> consented = given.filter(consent -> consent.connection() == mining.connection())
                .map(Consent::writeTools).orElse(Set.of());
        given = Optional.empty();
        return consented;
    }

    private void record(ToolsToCall tools) {
        given = Optional.of(new Consent(mining.connection(), Set.copyOf(tools.mayWrite())));
    }

    private record Consent(long connection, Set<String> writeTools) {
    }
}
