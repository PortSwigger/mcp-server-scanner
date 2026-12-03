package com.mcpscanner.signedin;

import java.net.URI;
import java.util.Locale;
import java.util.Objects;

final class SignInSite {

    private SignInSite() {
    }

    static boolean sameHost(URI authorizationEndpoint, URI mcpEndpoint) {
        String host = host(authorizationEndpoint);
        return !host.isEmpty() && host.equals(host(mcpEndpoint));
    }

    private static String host(URI uri) {
        return Objects.requireNonNullElse(uri.getHost(), "").toLowerCase(Locale.ROOT);
    }
}
