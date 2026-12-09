package com.mcpscanner.ui.access;

import java.util.List;

record CollectingPlan(ToolsToCall tools, List<String> callers, int passes) {

    CollectingPlan {
        callers = List.copyOf(callers);
    }
}
