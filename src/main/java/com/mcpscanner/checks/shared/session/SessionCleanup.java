package com.mcpscanner.checks.shared.session;

import com.mcpscanner.core.connection.HttpProbeSession;
import com.mcpscanner.http.CleanupSends;

public final class SessionCleanup {

    private SessionCleanup() {
    }

    public static void delete(HttpProbeSession session) {
        boolean interrupted = Thread.interrupted();
        try {
            CleanupSends.during(() -> {
                session.close();
                return null;
            });
        } catch (RuntimeException alreadyGone) {
            return;
        } finally {
            if (interrupted) {
                Thread.currentThread().interrupt();
            }
        }
    }
}
