package com.mcpscanner.ui.identities;

import com.mcpscanner.ui.widgets.MiddleEllipsis;
import com.mcpscanner.ui.widgets.ShortenedNames;

import java.awt.FontMetrics;
import java.util.List;

public final class CompareWithText {

    static final int NAME_CAP = 100;
    private static final int NAMED_USERS = 3;
    private static final String NOBODY = "no signed-in users";

    private CompareWithText() {
    }

    public static String of(List<String> names, FontMetrics metrics) {
        String shown = ShortenedNames.of(names.stream().map(name -> MiddleEllipsis.fit(name, metrics, NAME_CAP))
                .toList(), NAMED_USERS);
        return "Compare with " + (shown.isEmpty() ? NOBODY : shown) + " ▾";
    }
}
