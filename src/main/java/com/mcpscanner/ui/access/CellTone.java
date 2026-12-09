package com.mcpscanner.ui.access;

import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.access.AccessResult;
import com.mcpscanner.ui.widgets.SeverityColors;
import com.mcpscanner.ui.widgets.ThemeColors;

import java.awt.Color;
import java.util.Optional;
import java.util.function.Supplier;

enum CellTone {
    NONE(Optional.empty()),
    ISSUE(Optional.of(ThemeColors::error)),
    POSSIBLE_LEAK(Optional.of(ThemeColors::warning)),
    ALLOWED(Optional.of(SeverityColors.of(AuditIssueSeverity.INFORMATION)));

    private final Optional<Supplier<Color>> accent;

    CellTone(Optional<Supplier<Color>> accent) {
        this.accent = accent;
    }

    static CellTone of(AccessResult result) {
        return switch (result) {
            case ISSUE -> ISSUE;
            case POSSIBLE_LEAK -> POSSIBLE_LEAK;
            case ALLOWED -> ALLOWED;
            case AS_EXPECTED, NOT_CHECKED -> NONE;
        };
    }

    Optional<Color> accent() {
        return accent.map(Supplier::get);
    }
}
