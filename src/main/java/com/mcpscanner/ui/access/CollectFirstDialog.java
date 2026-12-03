package com.mcpscanner.ui.access;

import com.mcpscanner.ui.widgets.dialog.DialogAction;
import com.mcpscanner.ui.widgets.dialog.DialogShell;
import com.mcpscanner.ui.widgets.dialog.FactList;

final class CollectFirstDialog {

    static final String CONTINUE_WITHOUT = "Continue without IDs";

    private CollectFirstDialog() {
    }

    static DialogShell<MineFirstChoice> shell(CollectingPlan plan) {
        return DialogShell.asking(CollectingText.FIRST_TITLE, MineFirstChoice.CANCEL)
                .saying(CollectingText.FIRST_SENTENCE)
                .showing(new FactList(CollectingText.facts(plan)))
                .warning(CollectingText.WARNING)
                .action(DialogAction.answering("Cancel", MineFirstChoice.CANCEL))
                .action(DialogAction.answering(CONTINUE_WITHOUT, MineFirstChoice.CONTINUE_WITHOUT))
                .enterAction(DialogAction.answering(MineIdsControl.MINE, MineFirstChoice.MINE));
    }
}
