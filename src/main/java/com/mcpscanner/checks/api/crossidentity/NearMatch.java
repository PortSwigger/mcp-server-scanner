package com.mcpscanner.checks.api.crossidentity;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

final class NearMatch {

    static final double MINIMUM_MATCHING_VALUES = 0.9;

    private NearMatch() {
    }

    static boolean near(Map<String, JsonNode> owner, Map<String, JsonNode> other, Set<String> data) {
        return share(owner, other, data) >= MINIMUM_MATCHING_VALUES;
    }

    static double share(Map<String, JsonNode> owner, Map<String, JsonNode> other, Set<String> data) {
        Set<String> paths = new HashSet<>(owner.keySet());
        paths.addAll(other.keySet());
        paths.retainAll(data);
        if (paths.isEmpty()) {
            return 0;
        }
        long matching = paths.stream().filter(path -> Objects.equals(owner.get(path), other.get(path))).count();
        return (double) matching / paths.size();
    }
}
