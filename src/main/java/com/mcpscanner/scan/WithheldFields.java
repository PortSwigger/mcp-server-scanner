package com.mcpscanner.scan;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.function.Supplier;

final class WithheldFields {

    private final Map<ArgumentPath, JsonNode> probed = new LinkedHashMap<>();
    private int dropped;

    void offer(ArgumentPath path, Supplier<Optional<JsonNode>> placeholder) {
        if (probed.size() >= GenerationLimits.MOST_WITHHELD_FIELD_PROBES) {
            dropped++;
            return;
        }
        placeholder.get().ifPresent(value -> probed.put(path, value));
    }

    Map<ArgumentPath, JsonNode> probed() {
        return Collections.unmodifiableMap(probed);
    }

    Optional<String> droppedNote() {
        return dropped == 0 ? Optional.empty() : Optional.of(dropped + " optional fields beyond the first "
                + GenerationLimits.MOST_WITHHELD_FIELD_PROBES + " get no probe call of their own");
    }
}
