package com.mcpscanner.ui.widgets;

import java.util.List;

public final class ShortenedNames {

    private ShortenedNames() {
    }

    public static String of(List<String> names, int shown) {
        String named = String.join(", ", names.subList(0, Math.min(shown, names.size())));
        int unnamed = names.size() - shown;
        return unnamed > 0 ? named + " +" + unnamed + " more" : named;
    }
}
