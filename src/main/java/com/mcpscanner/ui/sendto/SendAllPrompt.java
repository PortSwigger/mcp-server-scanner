package com.mcpscanner.ui.sendto;

import com.mcpscanner.ui.widgets.DialogOwner;
import com.mcpscanner.ui.widgets.dialog.DialogAction;
import com.mcpscanner.ui.widgets.dialog.DialogShell;

import java.awt.Component;
import java.util.Objects;
import java.util.function.Predicate;

public final class SendAllPrompt implements SendAllConfirmation {

    static final int MOST_WITHOUT_ASKING = 10;

    private final Predicate<DialogShell<Boolean>> ask;

    public SendAllPrompt(DialogOwner owner, Component parent) {
        this(shell -> shell.ask(owner, parent));
    }

    SendAllPrompt(Predicate<DialogShell<Boolean>> ask) {
        this.ask = Objects.requireNonNull(ask);
    }

    @Override
    public boolean allows(SendAllBatch batch, String destination) {
        return batch.count() <= MOST_WITHOUT_ASKING || ask.test(shell(batch, destination));
    }

    private static DialogShell<Boolean> shell(SendAllBatch batch, String destination) {
        return DialogShell.asking("Send " + batch.counted() + " to " + destination + "?", false)
                .saying("Each becomes its own item in " + destination + ". Nothing is sent to the server.")
                .enterAction(DialogAction.answering("Cancel", false))
                .action(DialogAction.answering("Send " + batch.count(), true));
    }
}
