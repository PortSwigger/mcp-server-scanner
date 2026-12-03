package com.mcpscanner.identity;

import java.util.Objects;
import java.util.Optional;

public record MinedSource(String operation, String fieldPath, Optional<MinedPass> pass) {

    public MinedSource {
        Objects.requireNonNull(operation, "operation must not be null");
        Objects.requireNonNull(fieldPath, "fieldPath must not be null");
        Objects.requireNonNull(pass, "pass must not be null");
        operation = withoutQuery(operation);
    }

    public MinedSource(String operation, String fieldPath) {
        this(operation, fieldPath, Optional.empty());
    }

    private static String withoutQuery(String operation) {
        return operation.replaceFirst("[?#].*$", "");
    }
}
