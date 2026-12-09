package com.mcpscanner.ui;

import com.mcpscanner.ui.widgets.Plurals;
import com.mcpscanner.ui.widgets.dialog.CallTable;
import com.mcpscanner.ui.widgets.dialog.DialogAction;
import com.mcpscanner.ui.widgets.dialog.DialogShell;
import com.mcpscanner.ui.widgets.dialog.FactList;
import com.mcpscanner.ui.widgets.dialog.FactList.Fact;

import java.util.List;

final class ScopeIncreaseDialog {

    static final String TITLE = "Approve more OAuth scopes?";
    static final String APPROVE = "Open browser to approve";
    static final String NOTE = "If you decline, requests that need these scopes are rejected and everything else "
            + "carries on.";

    private ScopeIncreaseDialog() {
    }

    static DialogShell<Boolean> shell(ScopeRequest request) {
        return DialogShell.asking(TITLE, false)
                .saying(sentence(request.scopes().size()))
                .showing(new CallTable(List.of("Scopes requested"),
                        request.scopes().stream().map(List::of).toList()))
                .showing(new FactList(List.of(new Fact("Issuer", String.valueOf(request.issuer())),
                        new Fact("Resource", String.valueOf(request.resource())),
                        new Fact("Client", String.valueOf(request.clientId())))))
                .note(NOTE)
                .action(DialogAction.answering("Decline", false))
                .enterAction(DialogAction.answering(APPROVE, true));
    }

    static String sentence(int scopes) {
        return "The server asked for " + Plurals.count(scopes, "scope") + " your token does not have. Approving "
                + "opens your browser to authorise " + (scopes == 1 ? "it." : "them.");
    }
}
