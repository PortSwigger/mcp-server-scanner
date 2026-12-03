package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessItem;
import com.mcpscanner.checks.api.AccessItemKey;

final class AccessCellText {

    private AccessCellText() {
    }

    static String item(AccessItem item) {
        return (item.key().kind() == AccessItemKey.Kind.TOOL ? "tool  " : "resource  ") + item.key().name();
    }
}
