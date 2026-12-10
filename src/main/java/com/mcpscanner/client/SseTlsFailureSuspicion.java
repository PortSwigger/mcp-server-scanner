package com.mcpscanner.client;

import com.mcpscanner.core.connection.SseOpenException;

import javax.net.ssl.SSLException;
import java.io.IOException;
import java.net.ConnectException;
import java.net.URI;
import java.net.http.HttpTimeoutException;
import java.nio.channels.UnresolvedAddressException;
import java.util.List;

final class SseTlsFailureSuspicion {

    private static final List<Class<? extends Throwable>> NOT_TLS_FAILURES = List.of(
            ConnectException.class, HttpTimeoutException.class, UnresolvedAddressException.class,
            SseOpenException.class, SseStreamRejectedException.class);

    private SseTlsFailureSuspicion() {
    }

    static boolean suspected(String sseEndpoint, Throwable failure) {
        if (!isHttps(sseEndpoint)) return false;
        List<Throwable> chain = FailureChain.of(failure);
        if (chain.stream().anyMatch(SSLException.class::isInstance)) return true;
        return chain.stream().noneMatch(SseTlsFailureSuspicion::isKnownNonTlsFailure)
                && chain.stream().anyMatch(IOException.class::isInstance);
    }

    private static boolean isKnownNonTlsFailure(Throwable failure) {
        return NOT_TLS_FAILURES.stream().anyMatch(type -> type.isInstance(failure));
    }

    private static boolean isHttps(String endpoint) {
        try {
            return "https".equalsIgnoreCase(URI.create(endpoint).getScheme());
        } catch (IllegalArgumentException malformed) {
            return false;
        }
    }
}
