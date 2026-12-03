package com.mcpscanner.mcp.capability;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.mcp.McpMethods;

import java.util.Optional;
import java.util.function.Function;

public enum GatedMethod {
    TOOLS_LIST(Capability.TOOLS, McpMethods.TOOLS_LIST, AnswerShape.arrayAt("tools"), ProbeParams::listing),
    PROMPTS_LIST(Capability.PROMPTS, McpMethods.PROMPTS_LIST, AnswerShape.arrayAt("prompts"), ProbeParams::listing),
    RESOURCES_LIST(Capability.RESOURCES, McpMethods.RESOURCES_LIST, AnswerShape.arrayAt("resources"),
            ProbeParams::listing),
    RESOURCE_TEMPLATES_LIST(Capability.RESOURCES, McpMethods.RESOURCE_TEMPLATES_LIST,
            AnswerShape.arrayAt("resourceTemplates"), ProbeParams::listing),
    COMPLETION(Capability.COMPLETIONS, McpMethods.COMPLETION_COMPLETE, AnswerShape.arrayAt("completion", "values"),
            ProbeParams::completion),
    LOGGING(Capability.LOGGING, McpMethods.LOGGING_SET_LEVEL, AnswerShape.emptyResult(), ProbeParams::setLevel),
    RESOURCE_SUBSCRIPTION(Capability.RESOURCE_SUBSCRIPTION, McpMethods.RESOURCES_SUBSCRIBE,
            AnswerShape.emptyResult(), ProbeParams::onResource, McpMethods.RESOURCES_UNSUBSCRIBE);

    private final Capability capability;
    private final String method;
    private final AnswerShape shape;
    private final Function<ProbeInputs, Optional<String>> params;
    private final Optional<String> undoneBy;

    GatedMethod(Capability capability, String method, AnswerShape shape,
                Function<ProbeInputs, Optional<String>> params) {
        this(capability, method, shape, params, null);
    }

    GatedMethod(Capability capability, String method, AnswerShape shape,
                Function<ProbeInputs, Optional<String>> params, String undoneBy) {
        this.capability = capability;
        this.method = method;
        this.shape = shape;
        this.params = params;
        this.undoneBy = Optional.ofNullable(undoneBy);
    }

    public Capability capability() {
        return capability;
    }

    public String method() {
        return method;
    }

    public AnswerShape shape() {
        return shape;
    }

    public Optional<String> params(ProbeInputs inputs) {
        return params.apply(inputs);
    }

    public Optional<String> undoneBy() {
        return undoneBy;
    }

    public boolean answeredBy(Optional<JsonNode> successfulResult) {
        return successfulResult.filter(shape::fits).isPresent();
    }
}
