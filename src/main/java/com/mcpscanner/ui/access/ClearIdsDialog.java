package com.mcpscanner.ui.access;

import com.mcpscanner.ui.widgets.Plurals;
import com.mcpscanner.ui.widgets.dialog.ChoiceList;
import com.mcpscanner.ui.widgets.dialog.ChoiceList.Choice;
import com.mcpscanner.ui.widgets.dialog.DialogAction;
import com.mcpscanner.ui.widgets.dialog.DialogShell;

import java.util.List;

final class ClearIdsDialog {

    static final String TITLE = "Clear collected IDs?";
    static final String SENTENCE = "Collected IDs are deleted. Values you entered by hand are kept.";
    static final String NOTE = "Check access and Scan send schema defaults for these users until you collect again.";

    private ClearIdsDialog() {
    }

    static DialogShell<ClearChoice> shell(ClearCounts counts) {
        ChoiceList<ClearChoice> scope = new ChoiceList<>(List.of(
                new Choice<>(counts.userName() + " only · " + collected(counts.user()), ClearChoice.THIS_USER),
                new Choice<>("All users · " + collected(counts.all()), ClearChoice.ALL_USERS)));
        DialogAction<ClearChoice> clear = DialogAction.computing(clearLabel(counts.user()),
                () -> scope.selected().orElse(ClearChoice.CANCEL));
        scope.onChange(chosen -> clear.button().setText(clearLabel(
                chosen.filter(ClearChoice.ALL_USERS::equals).isPresent() ? counts.all() : counts.user())));
        return DialogShell.asking(TITLE, ClearChoice.CANCEL)
                .saying(SENTENCE)
                .showing(scope)
                .note(NOTE)
                .enterAction(DialogAction.answering("Cancel", ClearChoice.CANCEL))
                .action(clear);
    }

    static String clearLabel(int count) {
        return "Clear " + Plurals.count(count, "ID");
    }

    private static String collected(int count) {
        return Plurals.count(count, "collected ID");
    }
}
