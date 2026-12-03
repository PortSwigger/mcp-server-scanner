package com.mcpscanner.mcp.capability;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.Optional;
import java.util.UUID;

public final class UnknownMethodControl {

    public enum Outcome { REFUSED, ANSWERED, UNANSWERED }

    public static final String PARAMS = "{}";

    private final Outcome outcome;
    private final Optional<JsonNode> answer;

    private UnknownMethodControl(Outcome outcome, Optional<JsonNode> answer) {
        this.outcome = outcome;
        this.answer = answer;
    }

    public static String method() {
        return "mcp-scanner/no-such-method-" + UUID.randomUUID();
    }

    public static UnknownMethodControl refused() {
        return new UnknownMethodControl(Outcome.REFUSED, Optional.empty());
    }

    public static UnknownMethodControl answered(JsonNode result) {
        return new UnknownMethodControl(Outcome.ANSWERED, Optional.of(result));
    }

    public static UnknownMethodControl unanswered() {
        return new UnknownMethodControl(Outcome.UNANSWERED, Optional.empty());
    }

    public Outcome outcome() {
        return outcome;
    }

    public boolean admits(GatedMethod method, JsonNode result) {
        return outcome == Outcome.REFUSED
                || method.shape().distinctive() && answer.filter(result::equals).isEmpty();
    }
}
