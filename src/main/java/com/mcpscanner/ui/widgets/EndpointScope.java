package com.mcpscanner.ui.widgets;

import java.util.Objects;

public final class EndpointScope {

    private String current;

    public synchronized boolean changesTo(String endpoint) {
        boolean changed = !Objects.equals(current, endpoint);
        current = endpoint;
        return changed;
    }
}
