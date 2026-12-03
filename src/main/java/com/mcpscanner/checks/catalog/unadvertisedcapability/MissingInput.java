package com.mcpscanner.checks.catalog.unadvertisedcapability;

import com.mcpscanner.checks.api.SkipReason;
import com.mcpscanner.mcp.capability.GatedMethod;

import java.util.Map;

final class MissingInput {

    private static final Map<GatedMethod, String> WHY = Map.of(
            GatedMethod.COMPLETION, "no prompt with an argument was selected in this scan, and completion/complete "
                    + "is sent only to a selected prompt",
            GatedMethod.RESOURCE_SUBSCRIPTION, "no resource was selected in this scan, and resources/subscribe is "
                    + "sent only to a selected resource");

    private MissingInput() {
    }

    static SkipReason reason(GatedMethod method) {
        return SkipReason.prerequisiteMissing(WHY.getOrDefault(method, "no well-formed request to send"));
    }
}
