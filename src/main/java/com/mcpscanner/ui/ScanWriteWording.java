package com.mcpscanner.ui;

import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.scan.MinedArguments;

import java.awt.Component;
import java.util.List;
import java.util.function.Supplier;

record ScanWriteWording(Supplier<String> invoker) implements WriteToolWording {

    static String sentence(String invoker, int writes) {
        return invoker + " will call " + DestructiveScanConfirmation.Purpose.SCAN.counted(writes)
                + " with attacker-controlled inputs.";
    }

    static DestructiveScanConfirmation.Lines lines(List<McpToolDefinition> writes, String invoker) {
        return new DestructiveScanConfirmation.Lines(sentence(invoker, writes.size()), WriteToolRows.TOOL_COLUMNS,
                WriteToolRows.tools(writes), DestructiveScanConfirmation.Purpose.SCAN);
    }

    @Override
    public DestructiveScanConfirmation.Result ask(DestructiveScanPrompt prompt, Component parent,
                                                  List<McpToolDefinition> writes) {
        return prompt.ask(parent, writes, invoker.get());
    }

    @Override
    public DestructiveScanConfirmation.Lines minedLines(List<McpToolDefinition> writes, MinedArguments mined) {
        String sentence = invoker.get() + " will call " + DestructiveScanConfirmation.Purpose.SCAN.counted(
                writes.size()) + " with attacker-controlled inputs, starting from the arguments below. "
                + WriteToolRows.MINED_VALUES;
        return new DestructiveScanConfirmation.Lines(sentence, WriteToolRows.ARGUMENT_COLUMNS,
                WriteToolRows.withArguments(writes, mined), DestructiveScanConfirmation.Purpose.SCAN_WITH_MINED_VALUES);
    }
}
