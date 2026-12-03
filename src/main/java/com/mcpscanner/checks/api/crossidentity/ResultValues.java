package com.mcpscanner.checks.api.crossidentity;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.mcp.McpObjectMapper;

import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

final class ResultValues {

    private static final String STRUCTURED = "structuredContent";
    private static final String EMBEDDED = "(json)";

    private final Map<String, JsonNode> values = new LinkedHashMap<>();
    private final Set<String> data = new HashSet<>();
    private final WalkBudget budget = new WalkBudget();

    private ResultValues() {
    }

    static ResultValues of(JsonNode result) {
        ResultValues collected = new ResultValues();
        if (result != null) {
            collected.walk(result, "", false);
        }
        if (!collected.comparable()) {
            collected.values.clear();
            collected.data.clear();
        }
        return collected;
    }

    boolean comparable() {
        return budget.within();
    }

    Map<String, JsonNode> values() {
        return values;
    }

    Set<String> data() {
        return data;
    }

    boolean hasData() {
        return !data.isEmpty();
    }

    private void walk(JsonNode node, String path, boolean inData) {
        if (!budget.spendPath(path)) {
            return;
        }
        if (node.isObject()) {
            for (Iterator<Map.Entry<String, JsonNode>> fields = node.fields(); fields.hasNext() && comparable(); ) {
                Map.Entry<String, JsonNode> field = fields.next();
                walk(field.getValue(), step(path, field.getKey()),
                        inData || path.isEmpty() && STRUCTURED.equals(field.getKey()));
            }
        } else if (node.isArray()) {
            for (int index = 0; index < node.size() && comparable(); index++) {
                walk(node.get(index), step(path, String.valueOf(index)), inData);
            }
        } else {
            leaf(node, path, inData);
        }
    }

    private void leaf(JsonNode node, String path, boolean inData) {
        Optional<JsonNode> embedded = embeddedJson(node);
        if (embedded.isPresent()) {
            walk(embedded.get(), step(path, EMBEDDED), true);
            return;
        }
        if (!budget.spendLeaf()) {
            return;
        }
        values.put(path, node);
        if (inData) {
            data.add(path);
        }
    }

    private static Optional<JsonNode> embeddedJson(JsonNode node) {
        if (!node.isTextual()) {
            return Optional.empty();
        }
        try {
            JsonNode parsed = McpObjectMapper.INSTANCE.readTree(node.asText());
            return parsed != null && parsed.isContainerNode() ? Optional.of(parsed) : Optional.empty();
        } catch (Exception notJson) {
            return Optional.empty();
        }
    }

    private static String step(String path, String key) {
        return path + "/" + key.replace("~", "~0").replace("/", "~1");
    }
}
