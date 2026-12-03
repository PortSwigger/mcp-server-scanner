package com.mcpscanner.ui;

import com.mcpscanner.ui.widgets.dialog.DialogAction;
import com.mcpscanner.ui.widgets.dialog.DialogShell;
import com.mcpscanner.ui.widgets.dialog.FactList;
import com.mcpscanner.ui.widgets.dialog.FactList.Fact;

import java.util.List;

final class SignInServerApprovalDialog {

    private SignInServerApprovalDialog() {
    }

    static DialogShell<Boolean> shell(String host) {
        return DialogShell.asking("Use your sign-in at " + host + "?", false)
                .saying("A scan found the authorization server " + host + ", which is not on the MCP server's own "
                        + "host, so the OAuth consent check did not use your sign-in there.")
                .showing(new FactList(List.of(
                        new Fact("If you approve", "The check sends your cookies for " + host + " from Burp's "
                                + "cookie jar, gets a token in your name from it, then revokes it."),
                        new Fact("Only if", "You trust the MCP server to name this authorization server: a "
                                + "hostile server could name one you are signed in to."),
                        new Fact("Scope", "This project only. The host name is saved; no cookie or token is."))))
                .action(DialogAction.answering("Approve " + host, true))
                .enterAction(DialogAction.answering("Cancel", false));
    }
}
