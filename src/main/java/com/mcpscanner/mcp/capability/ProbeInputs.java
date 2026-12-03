package com.mcpscanner.mcp.capability;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.MissingNode;
import com.mcpscanner.mcp.McpMethods;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.mcp.McpPromptDefinition;
import com.mcpscanner.mcp.McpResourceDefinition;
import com.mcpscanner.mcp.McpResourceTemplateDefinition;
import com.mcpscanner.mcp.PromptArgument;

import java.util.List;
import java.util.Optional;
import java.util.stream.Stream;
import java.util.stream.StreamSupport;

public record ProbeInputs(Optional<CompletionReference> completion, Optional<String> resourceUri) {

    public static ProbeInputs none() {
        return new ProbeInputs(Optional.empty(), Optional.empty());
    }

    public static ProbeInputs fromCatalog(List<McpPromptDefinition> prompts,
                                          List<McpResourceTemplateDefinition> templates,
                                          List<McpResourceDefinition> resources) {
        Stream<Optional<CompletionReference>> fromPrompts = prompts.stream().map(prompt -> CompletionReference
                .forPrompt(prompt.name(), prompt.arguments().stream().map(PromptArgument::name).findFirst()));
        Stream<Optional<CompletionReference>> fromTemplates = templates.stream()
                .map(template -> CompletionReference.forTemplate(template.uriTemplate()));
        return new ProbeInputs(first(Stream.concat(fromPrompts, fromTemplates)),
                resources.stream().map(McpResourceDefinition::uri).filter(ProbeInputs::present).findFirst());
    }

    public static ProbeInputs fromRequests(List<String> bodies) {
        List<JsonNode> messages = bodies.stream().map(ProbeInputs::message).toList();
        return new ProbeInputs(
                first(paramsOf(messages, McpMethods.PROMPTS_GET).map(params -> CompletionReference.forPrompt(
                        text(params, "name"), fieldNames(params.path("arguments")).findFirst()))),
                paramsOf(messages, McpMethods.RESOURCES_READ).map(params -> text(params, "uri"))
                        .filter(ProbeInputs::present).findFirst());
    }

    private static Optional<CompletionReference> first(Stream<Optional<CompletionReference>> candidates) {
        return candidates.flatMap(Optional::stream).findFirst();
    }

    private static Stream<JsonNode> paramsOf(List<JsonNode> messages, String method) {
        return messages.stream().filter(message -> method.equals(message.path("method").asText()))
                .map(message -> message.path("params"));
    }

    private static Stream<String> fieldNames(JsonNode object) {
        return StreamSupport.stream(((Iterable<String>) object::fieldNames).spliterator(), false);
    }

    private static JsonNode message(String body) {
        try {
            JsonNode message = McpObjectMapper.INSTANCE.readTree(body == null ? "" : body);
            return message == null ? MissingNode.getInstance() : message;
        } catch (JsonProcessingException unreadable) {
            return MissingNode.getInstance();
        }
    }

    private static String text(JsonNode node, String member) {
        JsonNode value = node.path(member);
        return value.isTextual() ? value.asText() : null;
    }

    private static boolean present(String value) {
        return value != null && !value.isBlank();
    }
}
