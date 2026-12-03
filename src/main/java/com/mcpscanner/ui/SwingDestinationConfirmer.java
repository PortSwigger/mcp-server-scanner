package com.mcpscanner.ui;

import com.mcpscanner.auth.oauth.safety.SuspiciousDestinationConfirmer;
import com.mcpscanner.auth.oauth.safety.SuspiciousDestinationGate.Reason;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.ui.widgets.DialogOwner;
import com.mcpscanner.ui.widgets.Edt;

import java.awt.GraphicsEnvironment;
import java.lang.reflect.InvocationTargetException;
import java.util.Objects;
import java.util.function.BooleanSupplier;
import java.util.function.Predicate;

public final class SwingDestinationConfirmer implements SuspiciousDestinationConfirmer {

    private final McpEventLog eventLog;
    private final BooleanSupplier headless;
    private final Predicate<Reason> prompt;

    public SwingDestinationConfirmer(McpEventLog eventLog, DialogOwner owner) {
        this(eventLog, GraphicsEnvironment::isHeadless,
                reason -> OAuthDestinationDialog.shell(reason).ask(owner, null));
    }

    SwingDestinationConfirmer(McpEventLog eventLog, BooleanSupplier headless, Predicate<Reason> prompt) {
        this.eventLog = Objects.requireNonNull(eventLog, "eventLog");
        this.headless = headless;
        this.prompt = prompt;
    }

    @Override
    public boolean confirm(Reason reason) {
        if (headless.getAsBoolean()) {
            eventLog.warn("Suspicious OAuth destination prompt suppressed (headless JVM): " + reason.userMessage());
            return false;
        }
        try {
            return Edt.await(() -> prompt.test(reason));
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return failed(interrupted);
        } catch (InvocationTargetException failure) {
            return failed(failure);
        }
    }

    private boolean failed(Exception failure) {
        String detail = failure.getMessage() != null ? failure.getMessage() : failure.getClass().getSimpleName();
        eventLog.warn("Suspicious OAuth destination prompt failed: " + detail);
        return false;
    }
}
