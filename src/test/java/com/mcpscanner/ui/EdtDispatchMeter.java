package com.mcpscanner.ui;

import java.awt.AWTEvent;
import java.awt.EventQueue;
import java.awt.Toolkit;

final class EdtDispatchMeter extends EventQueue implements AutoCloseable {

    private volatile long longestNanos;

    static EdtDispatchMeter install() {
        EdtDispatchMeter meter = new EdtDispatchMeter();
        Toolkit.getDefaultToolkit().getSystemEventQueue().push(meter);
        return meter;
    }

    long longestMillis() {
        return longestNanos / 1_000_000;
    }

    @Override
    protected void dispatchEvent(AWTEvent event) {
        long start = System.nanoTime();
        super.dispatchEvent(event);
        longestNanos = Math.max(longestNanos, System.nanoTime() - start);
    }

    @Override
    public void close() {
        pop();
    }
}
