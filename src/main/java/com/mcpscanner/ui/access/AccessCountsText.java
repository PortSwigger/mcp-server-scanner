package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessResult;
import com.mcpscanner.access.AccessSnapshot;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

final class AccessCountsText {

    static final String DISCONNECTED = "Connect to list what each user can see.";

    private AccessCountsText() {
    }

    static String items(AccessSnapshot snapshot) {
        if (!snapshot.connected()) {
            return DISCONNECTED;
        }
        int items = snapshot.rows().size();
        return items + (items == 1 ? " item" : " items");
    }

    static List<Count> counts(AccessSnapshot snapshot) {
        List<Count> counts = new ArrayList<>();
        if (!snapshot.connected()) {
            return counts;
        }
        for (Map.Entry<AccessResult, Long> entry : snapshot.counts().entrySet()) {
            if (entry.getValue() > 0) {
                counts.add(new Count(entry.getKey(), entry.getValue() + " " + noun(entry.getKey(), entry.getValue())));
            }
        }
        return counts;
    }

    private static String noun(AccessResult result, long count) {
        boolean one = count == 1;
        return switch (result) {
            case ISSUE -> one ? "issue" : "issues";
            case POSSIBLE_LEAK -> one ? "possible leak" : "possible leaks";
            case ALLOWED -> "allowed?";
            case AS_EXPECTED -> "as expected";
            case NOT_CHECKED -> "not checked";
        };
    }

    record Count(AccessResult result, String text) {
    }
}
