package com.mcpscanner.checks.shared.session;

import java.net.URI;
import java.util.Locale;

record StreamingRoute(String scheme, String host, int port, String path) {

    static StreamingRoute of(String url) {
        try {
            URI uri = URI.create(url);
            String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            return new StreamingRoute(scheme, uri.getHost().toLowerCase(Locale.ROOT), port(uri, scheme),
                    uri.getRawPath() == null || uri.getRawPath().isEmpty() ? "/" : uri.getRawPath());
        } catch (RuntimeException unparseable) {
            return new StreamingRoute("", "", -1, withoutQuery(url));
        }
    }

    private static int port(URI uri, String scheme) {
        if (uri.getPort() != -1) {
            return uri.getPort();
        }
        return "https".equals(scheme) ? 443 : 80;
    }

    private static String withoutQuery(String url) {
        int query = url.indexOf('?');
        return query < 0 ? url : url.substring(0, query);
    }
}
