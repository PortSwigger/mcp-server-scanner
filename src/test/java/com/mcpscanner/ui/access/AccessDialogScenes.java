package com.mcpscanner.ui.access;

import com.mcpscanner.identity.EnteredValue;
import com.mcpscanner.ui.widgets.dialog.DialogShell;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

public final class AccessDialogScenes {

    private static final CollectingPlan PLAN = new CollectingPlan(new ToolsToCall(
            List.of("list_documents", "get_document", "archive_document", "delete_note", "update_email"),
            new java.util.LinkedHashMap<>(Map.of("archive_document", "(no arguments)", "delete_note",
                    "(no arguments)", "update_email", "email=user@example.com"))),
            List.of("alice", "bob", "carol", "No credential"), 2);

    private AccessDialogScenes() {
    }

    public static Map<String, Supplier<DialogShell<?>>> scenes() {
        Map<String, Supplier<DialogShell<?>>> scenes = new LinkedHashMap<>();
        scenes.put("collect-ids", () -> CollectIdsDialog.shell(PLAN));
        scenes.put("collect-first", () -> CollectFirstDialog.shell(PLAN));
        scenes.put("clear-ids", () -> ClearIdsDialog.shell(new ClearCounts("User 1", 7, 14)));
        scenes.put("add-value", () -> ValueDialog.shell("User 1", Optional.of(new EnteredValue("siteId",
                "3753d392-639a-42db-bc98-e0a622ac40aa"))));
        return scenes;
    }
}
