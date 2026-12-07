package com.mcpscanner.ui.sendto;

import javax.swing.JPopupMenu;
import java.util.Objects;
import java.util.Optional;

public final class SendAllMenu {

    private final SendToMenu sendTo;
    private final SendAllConfirmation confirmation;

    public SendAllMenu(SendToMenu sendTo, SendAllConfirmation confirmation) {
        this.sendTo = Objects.requireNonNull(sendTo);
        this.confirmation = Objects.requireNonNull(confirmation);
    }

    public JPopupMenu popupFor(SendAllBatch batch) {
        Optional<String> reason = sendTo.unavailableReason();
        JPopupMenu popup = new JPopupMenu();
        for (SendToDestination destination : sendTo.destinations()) {
            popup.add(SendToMenu.menuItem("Send " + batch.counted() + " to " + destination.name(), reason,
                    () -> sendAll(destination, batch)));
        }
        return popup;
    }

    private void sendAll(SendToDestination destination, SendAllBatch batch) {
        if (confirmation.allows(batch, destination.name())) {
            batch.requests().forEach(request -> sendTo.send(destination, request));
        }
    }
}
