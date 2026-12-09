package com.mcpscanner.identity;

import java.util.Objects;

public record SentValue(String argument, String value) {

    public SentValue {
        Objects.requireNonNull(argument, "argument must not be null");
        Objects.requireNonNull(value, "value must not be null");
    }
}
