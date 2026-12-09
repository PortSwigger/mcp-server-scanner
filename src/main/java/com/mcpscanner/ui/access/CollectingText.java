package com.mcpscanner.ui.access;

import com.mcpscanner.ui.widgets.Plurals;
import com.mcpscanner.ui.widgets.dialog.FactList.Fact;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

final class CollectingText {

    static final String FIRST_TITLE = "Collect IDs first?";
    static final String FIRST_SENTENCE = "No IDs have been collected on this connection, so Check access and Scan "
            + "would send schema defaults in place of real IDs.";
    static final String CONFIRM_TITLE = "Collect IDs?";
    static final String CONFIRM_SENTENCE = "Collecting calls the server's tools as each user and keeps the IDs in "
            + "the replies.";
    static final String WARNING = "Sends real requests. Run it only against a server you may test.";
    static final String OTHER_CALLS = "resource reads, resources/list and prompts";
    static final String WRITE_CALLS = "%s\nEach is first called once as every user with exactly the arguments "
            + "shown. Any call that carries a collected ID is shown to you before it is sent, once per pass.";

    private CollectingText() {
    }

    static List<Fact> facts(CollectingPlan plan) {
        List<Fact> facts = new ArrayList<>(List.of(new Fact("Collecting calls", calls(plan.tools())),
                new Fact("As", NameList.joined(plan.callers())),
                new Fact("Passes", Integer.toString(plan.passes()))));
        if (plan.tools().writes()) {
            facts.add(new Fact("Write tools", writeCalls(plan.tools())));
        }
        return facts;
    }

    static String calls(ToolsToCall tools) {
        if (tools.isEmpty()) {
            return "No tools, only " + OTHER_CALLS;
        }
        return toolCount(tools) + ", " + OTHER_CALLS;
    }

    static String writeCalls(ToolsToCall tools) {
        return WRITE_CALLS.formatted(tools.firstWriteArguments().entrySet().stream()
                .map(write -> write.getKey() + ": " + write.getValue()).collect(Collectors.joining("\n")));
    }

    private static String toolCount(ToolsToCall tools) {
        int count = tools.names().size();
        return tools.writes() ? Plurals.count(count, "tool") + " (" + tools.mayWrite().size() + " may write)"
                : Plurals.count(count, "read-only tool");
    }
}
