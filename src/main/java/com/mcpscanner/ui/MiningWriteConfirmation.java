package com.mcpscanner.ui;

import com.mcpscanner.access.mining.WriteBatch;
import com.mcpscanner.access.mining.WriteCallApproval;
import com.mcpscanner.ui.widgets.Edt;

import java.awt.Component;
import java.lang.reflect.InvocationTargetException;

public final class MiningWriteConfirmation implements WriteCallApproval {

    private final WriteCallPrompt prompt;
    private final Component parent;

    public MiningWriteConfirmation(WriteCallPrompt prompt, Component parent) {
        this.prompt = prompt;
        this.parent = parent;
    }

    @Override
    public boolean approve(WriteBatch batch) {
        try {
            return Edt.await(() -> prompt.ask(parent, MiningWriteLines.of(batch)).proceed());
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return false;
        } catch (InvocationTargetException failed) {
            throw new IllegalStateException(failed.getCause());
        }
    }
}
