package com.mcpscanner.ui.sendto;

import javax.swing.JPopupMenu;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.Executor;

public final class SendAllMenu {

    private final SendToMenu sendTo;
    private final SendAllConfirmation confirmation;
    private final Executor background;

    public SendAllMenu(SendToMenu sendTo, SendAllConfirmation confirmation, Executor background) {
        this.sendTo = Objects.requireNonNull(sendTo);
        this.confirmation = Objects.requireNonNull(confirmation);
        this.background = Objects.requireNonNull(background);
    }

    public JPopupMenu popupFor(SendAllBatch batch, SendAllProgress progress) {
        Optional<String> reason = sendTo.unavailableReason();
        JPopupMenu popup = new JPopupMenu();
        sendTo.destinations().stream().filter(SendToDestination::keepsEveryItem).forEach(destination ->
                popup.add(SendToMenu.menuItem("Send " + batch.counted() + " to " + destination.name(), reason,
                        () -> sendAll(destination, batch, progress))));
        return popup;
    }

    private void sendAll(SendToDestination destination, SendAllBatch batch, SendAllProgress progress) {
        if (confirmation.allows(batch, destination.name())) {
            progress.showing(0, batch.count());
            background.execute(() -> sendEach(destination, batch, progress));
        }
    }

    private void sendEach(SendToDestination destination, SendAllBatch batch, SendAllProgress progress) {
        int done = 0;
        for (SendToRequest request : batch.requests()) {
            if (Thread.currentThread().isInterrupted()) {
                return;
            }
            sendTo.send(destination, request);
            progress.showing(++done, batch.count());
        }
    }
}
