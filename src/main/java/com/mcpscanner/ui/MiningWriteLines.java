package com.mcpscanner.ui;

import com.mcpscanner.access.mining.MiningCall;
import com.mcpscanner.access.mining.WriteBatch;
import com.mcpscanner.ui.widgets.Plurals;

import java.util.List;

final class MiningWriteLines {

    static final List<String> COLUMNS = List.of("As", "Tool", WriteToolRows.ARGUMENTS);

    private MiningWriteLines() {
    }

    static DestructiveScanConfirmation.Lines of(WriteBatch batch) {
        List<MiningCall.ToolCall> calls = batch.calls();
        long tools = calls.stream().map(call -> call.tool().name()).distinct().count();
        String sentence = "Collecting will send " + DestructiveScanConfirmation.Purpose.MINING.counted(calls.size())
                + " to " + Plurals.count((int) tools, "tool") + ", exactly as shown.";
        List<List<String>> rows = batch.users().stream().flatMap(user -> user.calls().stream()
                .map(call -> List.of(user.user(), call.tool().name(), call.shownArguments()))).toList();
        return new DestructiveScanConfirmation.Lines(sentence, COLUMNS, rows,
                DestructiveScanConfirmation.Purpose.MINING);
    }
}
