package com.mcpscanner.ui.sendto;

@FunctionalInterface
public interface SendAllConfirmation {

    boolean allows(SendAllBatch batch, String destination);
}
