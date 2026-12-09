package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.checks.shared.oauth.HttpUris;

import java.net.URI;
import java.util.Optional;

final class AudienceName {

    private AudienceName() {
    }

    static String canonical(String audience) {
        return HttpUris.parse(audience).map(AudienceName::canonical).orElseGet(() -> withoutTrailingSlash(audience));
    }

    private static String canonical(URI uri) {
        String query = Optional.ofNullable(uri.getRawQuery()).map(raw -> "?" + raw).orElse("");
        return HttpUris.origin(uri) + HttpUris.pathWithoutTrailingSlash(uri) + query;
    }

    private static String withoutTrailingSlash(String audience) {
        return audience.endsWith("/") ? audience.substring(0, audience.length() - 1) : audience;
    }
}
