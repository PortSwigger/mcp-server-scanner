package com.mcpscanner.checks.api.crossidentity;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.HashSet;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

public final class ResultComparison {

    private ResultComparison() {
    }

    public static ResultMatch of(JsonNode owner, JsonNode other, ChangingFields changing) {
        if (Objects.equals(owner, other)) {
            return ResultMatch.SAME;
        }
        ResultValues ownerValues = ResultValues.of(owner);
        if (!ownerValues.hasData() || other == null) {
            return ResultMatch.DIFFERENT;
        }
        ResultValues otherValues = ResultValues.of(other);
        if (!otherValues.comparable()) {
            return ResultMatch.DIFFERENT;
        }
        Map<String, JsonNode> ownerStable = changing.stable(ownerValues);
        Map<String, JsonNode> otherStable = changing.stable(otherValues);
        if (changing.ignoresAny() && ownerStable.equals(otherStable)) {
            return ResultMatch.SAME_IGNORING_CHANGING_FIELDS;
        }
        return NearMatch.near(ownerStable, otherStable, data(ownerValues, otherValues)) ? ResultMatch.SIMILAR
                : ResultMatch.DIFFERENT;
    }

    public static boolean tolerant(JsonNode result) {
        return ResultValues.of(result).comparable();
    }

    public static double matchingShare(JsonNode owner, JsonNode other, ChangingFields changing) {
        ResultValues ownerValues = ResultValues.of(owner);
        ResultValues otherValues = ResultValues.of(other);
        return NearMatch.share(changing.stable(ownerValues), changing.stable(otherValues),
                data(ownerValues, otherValues));
    }

    private static Set<String> data(ResultValues owner, ResultValues other) {
        Set<String> data = new HashSet<>(owner.data());
        data.addAll(other.data());
        return data;
    }
}
