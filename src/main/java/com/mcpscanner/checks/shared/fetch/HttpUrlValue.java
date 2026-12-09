package com.mcpscanner.checks.shared.fetch;

import java.net.URI;
import java.net.URISyntaxException;

public final class HttpUrlValue {

    private HttpUrlValue() {}

    public static boolean isHttpUrl(String value) {
        if (value == null) {
            return false;
        }
        try {
            URI uri = new URI(value);
            String scheme = uri.getScheme();
            return ("http".equalsIgnoreCase(scheme) || "https".equalsIgnoreCase(scheme))
                    && uri.getHost() != null;
        } catch (URISyntaxException invalid) {
            return false;
        }
    }
}
