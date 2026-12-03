package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessRow;
import com.mcpscanner.access.AccessSnapshot;

import java.util.List;
import java.util.Optional;

final class CheckAccessReadiness {

    private CheckAccessReadiness() {
    }

    static final String NOTHING_TICKED = "Tick the items to check";

    static Optional<String> blocker(AccessSnapshot snapshot, List<AccessRow> ticked) {
        if (!snapshot.connected()) {
            return Optional.of("Connect to an MCP server first");
        }
        if (snapshot.rows().isEmpty()) {
            return Optional.of("No tools or resources to compare");
        }
        if (ticked.isEmpty()) {
            return Optional.of(NOTHING_TICKED);
        }
        return Optional.empty();
    }

    static boolean suggestsComparing(AccessSnapshot snapshot) {
        return snapshot.connected() && snapshot.comparedIdentities().isEmpty();
    }
}
