package com.mcpscanner.checks.shared.oauth;

import java.util.List;

public record ClientCleanup(int registered, int deleted, List<String> leftClientIds) {

    public ClientCleanup {
        leftClientIds = List.copyOf(leftClientIds);
    }

    public String summary() {
        String left = leftClientIds.isEmpty() ? "" : "; left registered: client_id " + String.join(", ", leftClientIds);
        return "deleted " + deleted + " of " + registered + " scanner-registered OAuth clients through RFC 7592" + left;
    }
}
