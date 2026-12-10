package com.mcpscanner.http;

import java.net.ConnectException;
import java.net.NoRouteToHostException;
import java.net.PortUnreachableException;
import java.net.UnknownHostException;
import java.util.List;

public final class UnreachableHost {

    private static final List<Class<? extends Exception>> CAUSES = List.of(UnknownHostException.class,
            ConnectException.class, NoRouteToHostException.class, PortUnreachableException.class);
    private static final int MAX_DEPTH = 8;

    private UnreachableHost() {
    }

    public static boolean is(Throwable failure) {
        return causedBy(failure, CAUSES);
    }

    public static boolean unknownHost(Throwable failure) {
        return causedBy(failure, List.of(UnknownHostException.class));
    }

    private static boolean causedBy(Throwable failure, List<Class<? extends Exception>> causes) {
        Throwable current = failure;
        for (int depth = 0; current != null && depth < MAX_DEPTH; depth++) {
            if (named(current, causes)) {
                return true;
            }
            current = current.getCause();
        }
        return false;
    }

    private static boolean named(Throwable failure, List<Class<? extends Exception>> causes) {
        String message = String.valueOf(failure.getMessage());
        return causes.stream().anyMatch(cause -> cause.isInstance(failure) || message.startsWith(cause.getName()));
    }
}
