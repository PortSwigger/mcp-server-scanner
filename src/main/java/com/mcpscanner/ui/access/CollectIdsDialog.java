package com.mcpscanner.ui.access;

import com.mcpscanner.ui.widgets.dialog.DialogAction;
import com.mcpscanner.ui.widgets.dialog.DialogShell;
import com.mcpscanner.ui.widgets.dialog.FactList;

final class CollectIdsDialog {

    private CollectIdsDialog() {
    }

    static DialogShell<Boolean> shell(CollectingPlan plan) {
        return DialogShell.asking(CollectingText.CONFIRM_TITLE, false)
                .saying(CollectingText.CONFIRM_SENTENCE)
                .showing(new FactList(CollectingText.facts(plan)))
                .warning(CollectingText.WARNING)
                .enterAction(DialogAction.answering("Cancel", false))
                .action(DialogAction.answering(MineIdsControl.MINE, true));
    }
}
