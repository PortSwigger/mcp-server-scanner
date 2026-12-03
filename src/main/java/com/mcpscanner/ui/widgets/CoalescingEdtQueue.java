package com.mcpscanner.ui.widgets;

import javax.swing.SwingUtilities;
import java.util.ArrayList;
import java.util.List;
import java.util.Queue;
import java.util.concurrent.ConcurrentLinkedQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;

public final class CoalescingEdtQueue<T> {

    private final Queue<T> pending = new ConcurrentLinkedQueue<>();
    private final AtomicBoolean drainScheduled = new AtomicBoolean();
    private final Consumer<List<T>> onEdt;

    public CoalescingEdtQueue(Consumer<List<T>> onEdt) {
        this.onEdt = onEdt;
    }

    public void offer(T item) {
        pending.add(item);
        if (drainScheduled.compareAndSet(false, true)) {
            SwingUtilities.invokeLater(this::drain);
        }
    }

    private void drain() {
        drainScheduled.set(false);
        List<T> batch = new ArrayList<>();
        for (T item = pending.poll(); item != null; item = pending.poll()) {
            batch.add(item);
        }
        onEdt.accept(batch);
    }
}
