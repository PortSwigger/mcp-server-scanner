package com.mcpscanner.auth.oauth.safety;

/**
 * Asks whether to fetch a destination that {@link SuspiciousDestinationGate} classified as
 * tolerated-with-prompt (loopback, RFC1918, link-local, cloud-metadata, cross-origin, etc.).
 * The gate has already classified the destination; the confirmer only says what the user chose.
 * The Swing prompt lives in the UI layer, which implements this port.
 */
@FunctionalInterface
public interface SuspiciousDestinationConfirmer {

    boolean confirm(SuspiciousDestinationGate.Reason reason);

    static SuspiciousDestinationConfirmer alwaysAllow() {
        return reason -> true;
    }

    static SuspiciousDestinationConfirmer alwaysDeny() {
        return reason -> false;
    }
}
