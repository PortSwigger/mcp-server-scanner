package com.mcpscanner.mcp.capability;

import com.mcpscanner.mcp.McpObjectMapper;

import java.util.Optional;

final class ProbeParams {

    static final String LOG_LEVEL = "debug";

    private ProbeParams() {
    }

    static Optional<String> listing(ProbeInputs inputs) {
        return Optional.of(McpObjectMapper.INSTANCE.createObjectNode().toString());
    }

    static Optional<String> completion(ProbeInputs inputs) {
        return inputs.completion().map(CompletionReference::params);
    }

    static Optional<String> setLevel(ProbeInputs inputs) {
        return Optional.of(McpObjectMapper.INSTANCE.createObjectNode().put("level", LOG_LEVEL).toString());
    }

    static Optional<String> onResource(ProbeInputs inputs) {
        return inputs.resourceUri()
                .map(uri -> McpObjectMapper.INSTANCE.createObjectNode().put("uri", uri).toString());
    }
}
