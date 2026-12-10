package com.mcpscanner.ui;

import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.scan.ToolCallEstimate;
import com.mcpscanner.ui.widgets.DialogOwner;

import java.awt.Component;
import java.util.List;

public interface DestructiveScanPrompt {

    static DestructiveScanPrompt modal(DialogOwner owner) {
        return new ModalDestructiveScanPrompt(owner);
    }

    DestructiveScanConfirmation.Result ask(Component parent, List<McpToolDefinition> nonReadOnly, String invoker);

    default DestructiveScanConfirmation.Result ask(Component parent, List<McpToolDefinition> nonReadOnly,
                                                   String invoker, ToolCallEstimate calls) {
        return ask(parent, nonReadOnly, invoker);
    }

    DestructiveScanConfirmation.Result askLines(Component parent, DestructiveScanConfirmation.Lines lines);
}
