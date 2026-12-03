package com.mcpscanner.ui.identities;

import com.mcpscanner.ui.widgets.dialog.DialogAction;
import com.mcpscanner.ui.widgets.dialog.DialogShell;

final class ReconnectDialog {

    private ReconnectDialog() {
    }

    static DialogShell<Boolean> shell(String user, String previousUser) {
        return DialogShell.asking("Reconnect as " + user + "?", false)
                .saying("The scanner session will be restarted as " + user + ".")
                .note(user.equals(previousUser) ? null
                        : previousUser + " becomes a compared user, replayed like any other ticked user.")
                .action(DialogAction.answering("Cancel", false))
                .enterAction(DialogAction.answering("Reconnect", true));
    }
}
