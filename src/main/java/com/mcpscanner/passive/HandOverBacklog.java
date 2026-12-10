package com.mcpscanner.passive;

final class HandOverBacklog {

    private final long budget;
    private long bytes;
    private int exchanges;

    HandOverBacklog(long budget) {
        this.budget = budget;
    }

    synchronized boolean admit(long size) {
        if (bytes + size > budget) {
            return false;
        }
        bytes += size;
        exchanges++;
        return true;
    }

    synchronized void release(long size) {
        bytes -= size;
        exchanges--;
    }

    synchronized long bytes() {
        return bytes;
    }

    synchronized boolean drained() {
        return exchanges == 0;
    }
}
