package com.mcpscanner.mcp;

import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.ConcurrentHashMap;

public final class LaunchedSelections implements ScanSelections {

    private final Map<String, Selection> bySeedBody = new ConcurrentHashMap<>();

    public Runnable remember(List<String> scanBodies) {
        List<String> bodies = scanBodies.stream().filter(Objects::nonNull).toList();
        Selection selection = new Selection(bodies);
        bodies.forEach(body -> bySeedBody.put(body, selection));
        return () -> bodies.forEach(body -> bySeedBody.remove(body, selection));
    }

    @Override
    public List<String> requestsScannedWith(String seedBody) {
        Selection selection = seedBody == null ? null : bySeedBody.get(seedBody);
        return selection == null ? List.of() : selection.bodies();
    }

    private static final class Selection {

        private final List<String> bodies;

        private Selection(List<String> bodies) {
            this.bodies = bodies;
        }

        private List<String> bodies() {
            return bodies;
        }
    }
}
