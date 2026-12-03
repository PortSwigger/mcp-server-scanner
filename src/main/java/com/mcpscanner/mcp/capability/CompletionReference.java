package com.mcpscanner.mcp.capability;

import com.fasterxml.jackson.databind.node.ObjectNode;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.mcp.uritemplate.TemplateExpression;
import com.mcpscanner.mcp.uritemplate.TemplateVariable;
import com.mcpscanner.mcp.uritemplate.UriTemplate;

import java.util.List;
import java.util.Optional;

public record CompletionReference(String type, String keyName, String key, String argument) {

    static final String PARTIAL_VALUE = "a";

    public static Optional<CompletionReference> forPrompt(String name, Optional<String> firstArgument) {
        return Optional.ofNullable(name).flatMap(prompt -> firstArgument
                .map(argument -> new CompletionReference("ref/prompt", "name", prompt, argument)));
    }

    public static Optional<CompletionReference> forTemplate(String uriTemplate) {
        return UriTemplate.parse(uriTemplate).flatMap(template -> template.expressions().stream()
                .map(TemplateExpression::variables).flatMap(List::stream)
                .map(TemplateVariable::name).findFirst()
                .map(variable -> new CompletionReference("ref/resource", "uri", uriTemplate, variable)));
    }

    String params() {
        ObjectNode params = McpObjectMapper.INSTANCE.createObjectNode();
        params.putObject("ref").put("type", type).put(keyName, key);
        params.putObject("argument").put("name", argument).put("value", PARTIAL_VALUE);
        return params.toString();
    }
}
