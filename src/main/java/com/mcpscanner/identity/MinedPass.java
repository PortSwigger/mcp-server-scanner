package com.mcpscanner.identity;

import java.util.Objects;
import java.util.Optional;

public record MinedPass(int number, Optional<SentValue> sent) {

    public MinedPass {
        Objects.requireNonNull(sent, "sent must not be null");
    }
}
