package com.mcpscanner.checks.shared.auth;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.mcp.McpObjectMapper;

import java.io.IOException;
import java.util.Base64;
import java.util.List;
import java.util.Optional;
import java.util.stream.StreamSupport;

public final class JwtClaims {

    private static final int SEGMENTS = 3;

    private final JsonNode payload;

    private JwtClaims(JsonNode payload) {
        this.payload = payload;
    }

    public static Optional<JwtClaims> of(String token) {
        String[] segments = token.split("\\.", -1);
        if (segments.length != SEGMENTS) {
            return Optional.empty();
        }
        try {
            JsonNode payload = McpObjectMapper.INSTANCE.readTree(Base64.getUrlDecoder().decode(segments[1]));
            return Optional.ofNullable(payload).filter(JsonNode::isObject).map(JwtClaims::new);
        } catch (IllegalArgumentException | IOException notAJwt) {
            return Optional.empty();
        }
    }

    public Optional<String> issuer() {
        return text("iss");
    }

    public List<String> audiences() {
        JsonNode audience = payload.path("aud");
        if (audience.isTextual()) {
            return List.of(audience.asText());
        }
        return StreamSupport.stream(audience.spliterator(), false).filter(JsonNode::isTextual)
                .map(JsonNode::asText).toList();
    }

    public Optional<String> clientId() {
        return text("client_id").or(() -> text("azp"));
    }

    private Optional<String> text(String claim) {
        return Optional.of(payload.path(claim)).filter(JsonNode::isTextual).map(JsonNode::asText);
    }
}
