package com.mcpscanner.ui;

import com.mcpscanner.checks.api.crossidentity.SyntheticLabel;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.scan.MinedArguments;
import com.mcpscanner.scan.ToolCallEstimate;

import java.awt.Component;
import java.util.List;

final class CheckAccessWriteWording implements WriteToolWording {

    @Override
    public DestructiveScanConfirmation.Result ask(DestructiveScanPrompt prompt, Component parent,
                                                  List<McpToolDefinition> writes, ToolCallEstimate calls) {
        return prompt.askLines(parent, lines(writes));
    }

    static DestructiveScanConfirmation.Lines lines(List<McpToolDefinition> writes) {
        return new DestructiveScanConfirmation.Lines(replay(writes.size()) + ".", WriteToolRows.TOOL_COLUMNS,
                WriteToolRows.tools(writes), DestructiveScanConfirmation.Purpose.CHECK_ACCESS);
    }

    @Override
    public DestructiveScanConfirmation.Lines minedLines(List<McpToolDefinition> writes, MinedArguments mined,
                                                        ToolCallEstimate calls) {
        return new DestructiveScanConfirmation.Lines(replay(writes.size()) + ", with the arguments below. "
                + WriteToolRows.MINED_VALUES, WriteToolRows.ARGUMENT_COLUMNS,
                WriteToolRows.withArguments(writes, mined),
                DestructiveScanConfirmation.Purpose.CHECK_ACCESS_WITH_MINED_VALUES);
    }

    private static String replay(int writes) {
        return "Check access will repeat the owner's calls to "
                + DestructiveScanConfirmation.Purpose.CHECK_ACCESS.counted(writes) + " as every compared user, "
                + SyntheticLabel.ALWAYS_COMPARED;
    }
}
