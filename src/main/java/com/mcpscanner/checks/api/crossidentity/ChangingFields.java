package com.mcpscanner.checks.api.crossidentity;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Collectors;

public final class ChangingFields {

    public static final ChangingFields NONE = new ChangingFields(() -> Set.of());

    private final Supplier<Set<String>> paths;
    private Set<String> learned;

    private ChangingFields(Supplier<Set<String>> paths) {
        this.paths = paths;
    }

    public static ChangingFields between(JsonNode first, JsonNode second) {
        Set<String> changing = changed(ResultValues.of(first), ResultValues.of(second));
        return new ChangingFields(() -> changing);
    }

    public static ChangingFields learnedOnDemand(Supplier<ChangingFields> learn) {
        return new ChangingFields(() -> learn.get().paths());
    }

    public boolean ignoresAny() {
        return !paths().isEmpty();
    }

    Map<String, JsonNode> stable(ResultValues result) {
        Set<String> ignored = paths();
        return result.values().entrySet().stream().filter(entry -> !ignored.contains(entry.getKey()))
                .collect(Collectors.toMap(Map.Entry::getKey, Map.Entry::getValue));
    }

    synchronized Set<String> paths() {
        if (learned == null) {
            learned = Set.copyOf(paths.get());
        }
        return learned;
    }

    private static Set<String> changed(ResultValues first, ResultValues second) {
        if (!first.comparable() || !second.comparable()) {
            return Set.of();
        }
        Set<String> all = new HashSet<>(first.values().keySet());
        all.addAll(second.values().keySet());
        Set<String> changing = all.stream()
                .filter(path -> !Objects.equals(first.values().get(path), second.values().get(path)))
                .collect(Collectors.toSet());
        boolean stableDataLeft = first.data().stream().anyMatch(path -> !changing.contains(path));
        return stableDataLeft ? changing : Set.of();
    }
}
