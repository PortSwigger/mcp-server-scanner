package com.mcpscanner.ui.sendto;

@FunctionalInterface
public interface SendAllProgress {

    void showing(int done, int total);
}
