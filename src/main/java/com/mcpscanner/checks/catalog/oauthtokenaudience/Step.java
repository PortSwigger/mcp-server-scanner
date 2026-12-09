package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.checks.api.SkipReason;

import java.util.Optional;

record Step<T>(Optional<T> value, Optional<SkipReason> skipped) {

    static <T> Step<T> reached(T value) {
        return new Step<>(Optional.of(value), Optional.empty());
    }

    static <T> Step<T> missing(String why) {
        return new Step<>(Optional.empty(), Optional.of(SkipReason.prerequisiteMissing(why)));
    }

    static <T> Step<T> notApplicable(String why) {
        return new Step<>(Optional.empty(), Optional.of(SkipReason.notApplicable(why)));
    }
}
