package com.mcpscanner.checks.catalog.downstreamrouteescape;

import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;

final class PayloadMask {

    private static final String PLACEHOLDER = "•";

    private final PathPunctuation pathPunctuation = new PathPunctuation();

    String mask(String text, String payload) {
        String withoutPayload = text;
        if (!payload.isEmpty()) {
            withoutPayload = withoutPayload.replace(payload, PLACEHOLDER)
                    .replace(URLEncoder.encode(payload, StandardCharsets.UTF_8), PLACEHOLDER);
        }
        return pathPunctuation.collapse(withoutPayload, PLACEHOLDER);
    }
}
