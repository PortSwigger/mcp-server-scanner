package com.mcpscanner.scan.request;

import com.mcpscanner.mcp.capability.AdvertisedCapabilities;
import com.mcpscanner.mcp.capability.GatedMethod;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

public record ServerCapabilities(Map<String, Object> advertised, Set<GatedMethod> answeredUnadvertised) {

    public ServerCapabilities {
        advertised = advertised == null ? Map.of() : withoutNullValues(advertised);
        answeredUnadvertised = answeredUnadvertised == null ? Set.of() : Set.copyOf(answeredUnadvertised);
    }

    public ServerCapabilities(Map<String, Object> advertised) {
        this(advertised, Set.of());
    }

    private static Map<String, Object> withoutNullValues(Map<String, Object> capabilities) {
        Map<String, Object> present = new HashMap<>();
        capabilities.forEach((name, value) -> {
            if (name != null && value != null) {
                present.put(name, value);
            }
        });
        return Map.copyOf(present);
    }

    public static ServerCapabilities none() {
        return new ServerCapabilities(Map.of());
    }

    public boolean advertises(String capability) {
        return advertised.containsKey(capability);
    }

    public boolean offers(GatedMethod method) {
        return answeredUnadvertised.contains(method)
                || AdvertisedCapabilities.of(advertised, null).advertises(method.capability());
    }
}
