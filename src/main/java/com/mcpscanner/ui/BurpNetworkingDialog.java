package com.mcpscanner.ui;

import com.mcpscanner.client.BurpNetworkingSetting;
import com.mcpscanner.ui.widgets.dialog.DialogAction;
import com.mcpscanner.ui.widgets.dialog.DialogShell;
import com.mcpscanner.ui.widgets.dialog.FactList;
import com.mcpscanner.ui.widgets.dialog.FactList.Fact;

import java.util.List;

final class BurpNetworkingDialog {

    static final String TITLE = "Burp can't read this server's replies";
    static final String TURN_OFF_AND_RECONNECT = "Turn off and reconnect";
    static final String SENTENCE = "This server streams its replies (text/event-stream), and Burp doesn't pass "
            + "streamed replies to extensions. The connection fails while \"" + BurpNetworkingSetting.NAME
            + "\" is on.";
    static final List<Fact> FACTS = List.of(
            new Fact("If you turn it off", "The extension sends its requests directly and reconnects now."),
            new Fact("What you lose", "Burp's client TLS certificates and upstream proxy no longer apply to those "
                    + "requests."),
            new Fact("To undo", "Turn it back on in Settings."));

    private BurpNetworkingDialog() {
    }

    static DialogShell<Boolean> shell() {
        return DialogShell.asking(TITLE, false)
                .saying(SENTENCE)
                .showing(new FactList(FACTS))
                .action(DialogAction.answering("Cancel", false))
                .enterAction(DialogAction.answering(TURN_OFF_AND_RECONNECT, true));
    }
}
