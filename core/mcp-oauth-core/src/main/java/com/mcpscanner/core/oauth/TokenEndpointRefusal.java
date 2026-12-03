package com.mcpscanner.core.oauth;

import java.util.Optional;
import java.util.Set;

final class TokenEndpointRefusal {
    private static final Set<Integer> REFUSAL_STATUSES = Set.of(400, 401);
    private static final Set<String> TERMINAL_ERRORS = Set.of("invalid_client", "invalid_grant", "unauthorized_client");

    private TokenEndpointRefusal() {
    }

    static Optional<String> terminalError(TokenResponse response) {
        if (!REFUSAL_STATUSES.contains(response.status())) return Optional.empty();
        return response.fields().get("error") instanceof String error && TERMINAL_ERRORS.contains(error)
                ? Optional.of(error) : Optional.empty();
    }
}
