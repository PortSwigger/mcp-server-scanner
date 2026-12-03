package com.mcpscanner.ui.access;

import com.mcpscanner.identity.Identity;
import com.mcpscanner.identity.MinedValue;
import com.mcpscanner.ui.widgets.Plurals;

import java.util.List;

record CollectedCounts(int total, int owned) {

    static CollectedCounts of(List<Identity> users) {
        List<MinedValue> collected = users.stream().flatMap(user -> collectedFor(user).stream()).toList();
        return new CollectedCounts(collected.size(), (int) collected.stream().filter(MinedValue::isOwned).count());
    }

    static List<MinedValue> collectedFor(Identity user) {
        return user.ownedValues().mined();
    }

    List<String> parts() {
        return List.of(Plurals.count(total, "ID"), owned + " private", (total - owned) + " shared");
    }
}
