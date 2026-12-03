package com.mcpscanner.mcp.capability;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.mcp.McpObjectMapper;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

public record AdvertisedCapabilities(JsonNode capabilities, String protocolVersion) {

    public static AdvertisedCapabilities of(Map<String, Object> capabilities, String protocolVersion) {
        return new AdvertisedCapabilities(McpObjectMapper.INSTANCE.valueToTree(
                capabilities == null ? Map.of() : capabilities), protocolVersion);
    }

    public boolean advertises(Capability capability) {
        return capability.advertisedIn(capabilities);
    }

    public List<GatedMethod> unadvertised(List<GatedMethod> methods) {
        return methods.stream()
                .filter(method -> method.capability().definedIn(protocolVersion))
                .filter(method -> !advertises(method.capability()))
                .toList();
    }

    public List<GatedMethod> unadvertised() {
        return unadvertised(Arrays.asList(GatedMethod.values()));
    }

    public List<GatedMethod> undefined() {
        return Arrays.stream(GatedMethod.values())
                .filter(method -> !method.capability().definedIn(protocolVersion))
                .toList();
    }
}
