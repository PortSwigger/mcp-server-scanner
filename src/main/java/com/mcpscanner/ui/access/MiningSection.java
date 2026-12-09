package com.mcpscanner.ui.access;

import com.mcpscanner.access.mining.WriteCallApproval;
import com.mcpscanner.identity.Identity;
import com.mcpscanner.identity.OwnedValueStore;
import com.mcpscanner.ui.widgets.Edt;

import javax.swing.JComponent;
import javax.swing.JPanel;
import java.awt.BorderLayout;
import java.util.List;
import java.util.Set;
import java.util.function.Supplier;

final class MiningSection {

    private final MineIdsControl control;
    private final OwnedValuesView values;
    private final MineFirstGate gate;
    private final JPanel view = new JPanel(new BorderLayout());
    private final OwnedValueStore store;
    private final Supplier<List<Identity>> users;
    private final Runnable storeChanged = () -> Edt.run(this::reportCountChange);
    private Runnable countChanged = () -> { };
    private int reportedCount;

    MiningSection(MiningServices services, WriteCallApproval approval, java.awt.Component parent,
                  Runnable reportChanged, ToolChoice tools) {
        MiningConsent consent = new MiningConsent(services.mining(), services.dialogs(), tools.ticks());
        this.control = new MineIdsControl(services, consent, approval, reportChanged, tools);
        this.values = new OwnedValuesView(services.ownedValues(), services.users(), services.dialogs());
        this.gate = new MineFirstGate(services.mining(), consent, parent, control);
        this.store = services.ownedValues();
        this.users = services.users();
        this.reportedCount = collectedCount();
        view.add(control, BorderLayout.NORTH);
        view.add(values, BorderLayout.CENTER);
        store.addListener(storeChanged);
    }

    JComponent view() {
        return view;
    }

    int collectedCount() {
        return CollectedCounts.of(users.get()).total();
    }

    void onCollectedCountChange(Runnable listener) {
        countChanged = listener;
    }

    MineIdsControl control() {
        return control;
    }

    OwnedValuesView values() {
        return values;
    }

    LaunchGate mineFirst() {
        return gate;
    }

    Set<String> usersWithoutIds() {
        return control.usersWithoutIds();
    }

    void refresh() {
        control.refresh();
        values.refresh();
    }

    void dispose() {
        store.removeListener(storeChanged);
        control.dispose();
        values.dispose();
    }

    private void reportCountChange() {
        int count = collectedCount();
        if (count != reportedCount) {
            reportedCount = count;
            countChanged.run();
        }
    }
}
