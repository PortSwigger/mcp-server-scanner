package com.mcpscanner.identity.discovery;

import com.mcpscanner.core.connection.ConnectionAuthException;
import com.mcpscanner.core.connection.RecoveryResult;
import com.mcpscanner.identity.FailureReason;

import java.util.Optional;

record DiscoveryFailure(String reason, boolean signInRefused) {

    static DiscoveryFailure of(Throwable failure) {
        return authFailure(failure)
                .map(auth -> new DiscoveryFailure(signInReason(auth.result()), true))
                .orElseGet(() -> new DiscoveryFailure(FailureReason.of(failure), false));
    }

    private static Optional<ConnectionAuthException> authFailure(Throwable failure) {
        for (Throwable cause = failure; cause != null; cause = cause.getCause() == cause ? null : cause.getCause()) {
            if (cause instanceof ConnectionAuthException auth) {
                return Optional.of(auth);
            }
        }
        return Optional.empty();
    }

    private static String signInReason(RecoveryResult result) {
        return result == RecoveryResult.APPROVAL_REQUIRED ? "the server asks for an interactive sign-in"
                : "the server refused its credentials";
    }
}
