package com.mcpscanner.scan;

import java.util.List;
import java.util.Map;
import java.util.Objects;

final class SchemaNodes {

    static final String ARRAY = "array";

    private SchemaNodes() {}

    static Map<String, Object> argumentObjectSchema(Map<String, Object> schema) {
        if (schema.containsKey("properties")) {
            return schema;
        }
        Map<String, Object> composed = resolveComposition(schema);
        return composed == null ? schema : argumentObjectSchema(composed);
    }

    static Map<String, Object> resolveComposition(Map<String, Object> propertySchema) {
        for (String key : List.of("oneOf", "anyOf", "allOf")) {
            Map<String, Object> first = firstSubSchema(propertySchema.get(key));
            if (first != null) {
                return first;
            }
        }
        return null;
    }

    static Map<String, Object> arraySchema(Map<String, Object> propertySchema) {
        if (ARRAY.equals(declaredType(propertySchema))) {
            return propertySchema;
        }
        if (propertySchema.get("anyOf") instanceof List<?> alternatives) {
            return alternatives.stream().map(SchemaNodes::asMap).filter(Objects::nonNull)
                    .filter(alternative -> ARRAY.equals(declaredType(alternative))).findFirst().orElse(null);
        }
        return null;
    }

    static boolean mayHoldAnItem(Map<String, Object> array) {
        return asInt(array.get("maxItems"), 1) >= 1;
    }

    static String declaredType(Map<String, Object> propertySchema) {
        Object type = propertySchema.get("type");
        if (type instanceof List<?> types) {
            return types.stream().filter(String.class::isInstance).map(String.class::cast)
                    .filter(name -> !"null".equals(name)).findFirst().orElse(null);
        }
        return type instanceof String name ? name : null;
    }

    @SuppressWarnings("unchecked")
    static Map<String, Object> asMap(Object value) {
        return value instanceof Map ? (Map<String, Object>) value : null;
    }

    static int asInt(Object value, int fallback) {
        return value instanceof Number number ? number.intValue() : fallback;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> firstSubSchema(Object compositionNode) {
        if (compositionNode instanceof List<?> list && !list.isEmpty() && list.get(0) instanceof Map) {
            return (Map<String, Object>) list.get(0);
        }
        return null;
    }
}
