package com.mcpscanner.logging;

import java.util.Arrays;
import java.util.Optional;

public final class FailureOrigin {

    private static final String EXTENSION_PACKAGE = "com.mcpscanner.";

    private FailureOrigin() {
    }

    public static String describe(Throwable failure) {
        return FailureDescription.of(failure) + origin(failure.getStackTrace());
    }

    private static String origin(StackTraceElement[] frames) {
        if (frames.length == 0) {
            return ", origin unknown";
        }
        return ", thrown at " + frames[0] + caller(frames);
    }

    private static String caller(StackTraceElement[] frames) {
        if (isExtension(frames[0])) {
            return "";
        }
        Optional<StackTraceElement> extension = Arrays.stream(frames).filter(FailureOrigin::isExtension).findFirst();
        return extension.map(frame -> ", called from " + frame).orElse("");
    }

    private static boolean isExtension(StackTraceElement frame) {
        return frame.getClassName().startsWith(EXTENSION_PACKAGE);
    }
}
