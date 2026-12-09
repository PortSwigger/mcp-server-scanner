package com.mcpscanner.ui.sendto;

import com.mcpscanner.ui.widgets.OffEdtFeed;
import com.mcpscanner.ui.widgets.UiReads;

import java.util.function.Supplier;

public final class LiveSendToShortcuts implements Supplier<SendToShortcuts> {

    static final long READ_INTERVAL_MILLIS = 2_000;

    private final OffEdtFeed<SendToShortcuts> reads;
    private final Runnable onChange;
    private volatile SendToShortcuts current = SendToShortcuts.defaults();

    public LiveSendToShortcuts(UiReads uiReads, Supplier<String> userOptionsJson, Runnable onChange) {
        this.onChange = onChange;
        this.reads = uiReads.feed(READ_INTERVAL_MILLIS, () -> SendToShortcuts.read(userOptionsJson), this::apply);
    }

    @Override
    public SendToShortcuts get() {
        reads.request();
        return current;
    }

    private void apply(SendToShortcuts read) {
        if (!read.equals(current)) {
            current = read;
            onChange.run();
        }
    }
}
