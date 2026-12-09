package com.mcpscanner.http;

import java.util.function.Supplier;

public final class CleanupSends {

    private static final ThreadLocal<Boolean> ACTIVE = ThreadLocal.withInitial(() -> false);

    private CleanupSends() {
    }

    public static <T> T during(Supplier<T> cleanup) {
        boolean previous = ACTIVE.get();
        ACTIVE.set(true);
        try {
            return cleanup.get();
        } finally {
            ACTIVE.set(previous);
        }
    }

    static boolean active() {
        return ACTIVE.get();
    }
}
