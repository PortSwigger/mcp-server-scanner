package com.mcpscanner.auth.oauth.discovery;

import com.mcpscanner.http.UnreachableHost;

import java.net.URI;
import java.util.Optional;

final class UnreachableEndpoint {

    private UnreachableEndpoint() {
    }

    static Optional<String> reason(RuntimeException failure, URI endpoint) {
        if (UnreachableHost.unknownHost(failure)) {
            return Optional.of("Host " + endpoint.getHost() + " was not found — check the endpoint");
        }
        if (UnreachableHost.is(failure)) {
            return Optional.of("Nothing is listening at " + endpoint.getHost() + ":" + port(endpoint)
                    + " (the connection was refused) — check the endpoint");
        }
        return Optional.empty();
    }

    private static int port(URI endpoint) {
        if (endpoint.getPort() != -1) {
            return endpoint.getPort();
        }
        return "https".equalsIgnoreCase(endpoint.getScheme()) ? 443 : 80;
    }
}
