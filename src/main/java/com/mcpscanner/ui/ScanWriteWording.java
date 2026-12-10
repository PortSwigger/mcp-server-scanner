package com.mcpscanner.ui;

import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.scan.MinedArguments;
import com.mcpscanner.scan.ToolCallEstimate;

import java.awt.Component;
import java.util.List;
import java.util.function.Supplier;

record ScanWriteWording(Supplier<String> invoker) implements WriteToolWording {

    private static final String AS_SHOWN = ", each about as many times as shown";

    static String sentence(String invoker, int writes) {
        return sentence(invoker, writes, ToolCallEstimate.NONE) + ".";
    }

    static DestructiveScanConfirmation.Lines lines(List<McpToolDefinition> writes, String invoker) {
        return lines(writes, invoker, ToolCallEstimate.NONE);
    }

    static DestructiveScanConfirmation.Lines lines(List<McpToolDefinition> writes, String invoker,
                                                   ToolCallEstimate calls) {
        return new DestructiveScanConfirmation.Lines(sentence(invoker, writes.size(), calls) + ".",
                WriteToolRows.columns(WriteToolRows.TOOL_COLUMNS, calls),
                WriteToolRows.rows(WriteToolRows.tools(writes), writes, calls),
                DestructiveScanConfirmation.Purpose.SCAN);
    }

    @Override
    public DestructiveScanConfirmation.Result ask(DestructiveScanPrompt prompt, Component parent,
                                                  List<McpToolDefinition> writes, ToolCallEstimate calls) {
        return prompt.ask(parent, writes, invoker.get(), calls);
    }

    @Override
    public DestructiveScanConfirmation.Lines minedLines(List<McpToolDefinition> writes, MinedArguments mined,
                                                        ToolCallEstimate calls) {
        String sentence = sentence(invoker.get(), writes.size(), calls) + ", starting from the arguments below. "
                + WriteToolRows.MINED_VALUES;
        return new DestructiveScanConfirmation.Lines(sentence,
                WriteToolRows.columns(WriteToolRows.ARGUMENT_COLUMNS, calls),
                WriteToolRows.rows(WriteToolRows.withArguments(writes, mined), writes, calls),
                DestructiveScanConfirmation.Purpose.SCAN_WITH_MINED_VALUES);
    }

    private static String sentence(String invoker, int writes, ToolCallEstimate calls) {
        return invoker + " will call " + DestructiveScanConfirmation.Purpose.SCAN.counted(writes)
                + " with attacker-controlled inputs" + (calls.known() ? AS_SHOWN : "");
    }
}
