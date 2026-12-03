package com.mcpscanner.ui.access;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.access.OwnerRequests;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.ui.sendto.SendToDestination;

import java.util.Optional;
import java.util.concurrent.Executor;
import java.util.function.Consumer;
import java.util.function.Supplier;

final class PairSender {

    private final OwnerRequests requests;
    private final Supplier<Optional<SendToDestination>> repeater;
    private final Consumer<String> errors;
    private final Executor sends;

    PairSender(OwnerRequests requests, Supplier<Optional<SendToDestination>> repeater, Consumer<String> errors,
               Executor sends) {
        this.requests = requests;
        this.repeater = repeater;
        this.errors = errors;
        this.sends = sends;
    }

    Optional<String> blocker(boolean connected) {
        if (repeater.get().isEmpty()) {
            return Optional.of("Repeater is not available");
        }
        return connected ? Optional.empty() : Optional.of("Connect to an MCP server first");
    }

    void send(AccessRow row, Principal principal) {
        sends.execute(() -> sendNow(row, principal));
    }

    private void sendNow(AccessRow row, Principal principal) {
        try {
            SendToDestination destination = repeater.get().orElseThrow();
            send(destination, requests.forOwner(row), row, row.owner());
            send(destination, requests.as(row, principal), row, principal);
        } catch (RuntimeException failure) {
            errors.accept("Send to Repeater failed: " + failure.getMessage());
        }
    }

    private static void send(SendToDestination destination, HttpRequest request, AccessRow row, Principal as) {
        destination.send(request, row.item().key().name() + " as " + as.name());
    }
}
