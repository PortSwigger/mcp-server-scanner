package com.mcpscanner.access.mining;

import java.util.HashSet;
import java.util.Set;

final class RunWriteApproval implements WriteCallApproval {

    private final WriteCallApproval approval;
    private final Set<String> consentedTools;
    private final Set<String> shownCalls = new HashSet<>();
    private boolean approved = true;

    RunWriteApproval(WriteCallApproval approval, Set<String> consentedTools) {
        this.approval = approval;
        this.consentedTools = Set.copyOf(consentedTools);
    }

    @Override
    public synchronized boolean approve(WriteBatch batch) {
        if (!approved) {
            return false;
        }
        WriteBatch unshown = batch.only((user, call) -> !consentedUpFront(call) && !shownCalls.contains(key(user, call)));
        if (!unshown.isEmpty()) {
            approved = approval.approve(unshown);
            unshown.users().forEach(user -> user.calls().forEach(call -> shownCalls.add(key(user.user(), call))));
        }
        return approved;
    }

    private boolean consentedUpFront(MiningCall.ToolCall call) {
        return call.arguments().isEmpty() && consentedTools.contains(call.tool().name());
    }

    private static String key(String user, MiningCall.ToolCall call) {
        return user + "\u0000" + call.tool().name() + "\u0000" + call.params().path("arguments");
    }
}
