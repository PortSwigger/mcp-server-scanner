package com.mcpscanner.scan;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static com.mcpscanner.scan.SchemaNodes.arraySchema;
import static com.mcpscanner.scan.SchemaNodes.asInt;
import static com.mcpscanner.scan.SchemaNodes.asMap;
import static com.mcpscanner.scan.SchemaNodes.declaredType;
import static com.mcpscanner.scan.SchemaNodes.mayHoldAnItem;
import static com.mcpscanner.scan.SchemaNodes.resolveComposition;

final class DefaultValues {

    private static final String PLACEHOLDER_STRING = StringPlaceholder.PLAIN;
    private static final List<String> DECLARED_VALUES = List.of("default", "const", "enum", "examples");

    private final GenerationLimits limits;
    private final Set<String> clamps;

    DefaultValues(GenerationLimits limits) {
        this(limits, new LinkedHashSet<>());
    }

    private DefaultValues(GenerationLimits limits, Set<String> clamps) {
        this.limits = limits;
        this.clamps = clamps;
    }

    record Placeholder(Object value, Map<String, Object> schema, boolean withheld) {

        boolean builtFromProperties() {
            return DECLARED_VALUES.stream().noneMatch(schema::containsKey);
        }
    }

    List<String> clamps() {
        return List.copyOf(clamps);
    }

    Map<String, Object> objectValue(Map<String, Object> objectSchema) {
        Map<String, Object> values = new LinkedHashMap<>();
        placeholdersOf(objectSchema).forEach((name, placeholder) -> {
            if (!placeholder.withheld()) {
                values.put(name, placeholder.value());
            }
        });
        return values;
    }

    Map<String, Placeholder> placeholdersOf(Map<String, Object> objectSchema) {
        Map<String, Object> properties = asMap(objectSchema.get("properties"));
        Map<String, Placeholder> placeholders = new LinkedHashMap<>();
        if (properties == null) {
            return placeholders;
        }
        for (Map.Entry<String, Object> entry : properties.entrySet()) {
            Map<String, Object> child = asMap(entry.getValue());
            if (child != null) {
                Object value = resolve(entry.getKey(), child);
                placeholders.put(entry.getKey(), new Placeholder(value, child,
                        starvesTheCall(objectSchema, entry.getKey(), child, value)));
            }
        }
        return placeholders;
    }

    private Object resolve(String name, Map<String, Object> propertySchema) {
        Optional<List<Object>> items = fuzzableStringArray(name, propertySchema);
        if (items.isPresent()) {
            return items.get();
        }
        for (String declared : List.of("default", "const")) {
            if (propertySchema.containsKey(declared)) {
                return propertySchema.get(declared);
            }
        }
        Map<String, Object> composed = resolveComposition(propertySchema);
        if (composed != null) {
            return resolve(name, composed);
        }
        if (propertySchema.containsKey("enum")) {
            return firstEnumValue(propertySchema);
        }
        if (propertySchema.get("examples") instanceof List<?> examples && !examples.isEmpty()) {
            return examples.get(0);
        }
        return resolveByType(name, propertySchema);
    }

    private Optional<List<Object>> fuzzableStringArray(String name, Map<String, Object> propertySchema) {
        Map<String, Object> array = arraySchema(propertySchema);
        Map<String, Object> items = array == null ? null : asMap(array.get("items"));
        if (items == null || !emptyByDefault(propertySchema) || !mayHoldAnItem(array)
                || !"string".equals(declaredType(items))) {
            return Optional.empty();
        }
        return Optional.of(List.of(resolve(name, items)));
    }

    private Object resolveByType(String name, Map<String, Object> propertySchema) {
        String type = declaredType(propertySchema);
        if (type == null) {
            return PLACEHOLDER_STRING;
        }
        return switch (type) {
            case "string" -> stringValue(name, propertySchema);
            case "integer" -> (long) Math.ceil(boundedNumber(propertySchema, 1));
            case "number" -> boundedNumber(propertySchema, 0.5);
            case "boolean" -> Boolean.FALSE;
            case "array" -> arrayValue(name, propertySchema);
            case "object" -> objectValue(propertySchema);
            default -> PLACEHOLDER_STRING;
        };
    }

    private String stringValue(String name, Map<String, Object> propertySchema) {
        int minLength = asInt(propertySchema.get("minLength"), 0);
        if (minLength > limits.longestString()) {
            clamps.add(name + ": minLength " + minLength + " clamped to " + limits.longestString());
        }
        return StringPlaceholder.forProperty(name, propertySchema, limits.longestString());
    }

    private List<Object> arrayValue(String name, Map<String, Object> propertySchema) {
        int minItems = asInt(propertySchema.get("minItems"), 0);
        if (minItems <= 0) {
            return List.of();
        }
        if (minItems > limits.mostItems()) {
            clamps.add(name + ": minItems " + minItems + " clamped to " + limits.mostItems());
        }
        int items = Math.min(minItems, limits.mostItems());
        Map<String, Object> itemSchema = asMap(propertySchema.get("items"));
        Object element = itemSchema != null ? withinEachOf(items).resolve(name, itemSchema) : PLACEHOLDER_STRING;
        return new ArrayList<>(Collections.nCopies(items, element));
    }

    private DefaultValues withinEachOf(int items) {
        return new DefaultValues(limits.withinEachOf(items), clamps);
    }

    private static Object firstEnumValue(Map<String, Object> propertySchema) {
        Object values = propertySchema.get("enum");
        if (values instanceof List<?> list && !list.isEmpty()) {
            return list.get(0);
        }
        return defaultForType(declaredType(propertySchema));
    }

    private static Object defaultForType(String type) {
        if (type == null) {
            return PLACEHOLDER_STRING;
        }
        return switch (type) {
            case "integer" -> 1L;
            case "number" -> 1.0;
            case "boolean" -> Boolean.FALSE;
            case "array" -> List.of();
            case "object" -> Map.of();
            default -> PLACEHOLDER_STRING;
        };
    }

    private static boolean emptyByDefault(Map<String, Object> propertySchema) {
        Object declared = propertySchema.get("default");
        return declared == null || declared instanceof List<?> list && list.isEmpty();
    }

    private static double boundedNumber(Map<String, Object> propertySchema, double step) {
        if (propertySchema.get("minimum") instanceof Number minimum) {
            return minimum.doubleValue();
        }
        if (propertySchema.get("exclusiveMinimum") instanceof Number exclusiveMinimum) {
            return Math.floor(exclusiveMinimum.doubleValue()) + 1;
        }
        double upper = propertySchema.get("maximum") instanceof Number maximum ? maximum.doubleValue() : 1.0;
        if (propertySchema.get("exclusiveMaximum") instanceof Number exclusiveMaximum) {
            upper = Math.min(upper, exclusiveMaximum.doubleValue() - step);
        }
        return Math.min(1.0, upper);
    }

    private static boolean starvesTheCall(Map<String, Object> objectSchema, String name,
                                          Map<String, Object> property, Object placeholder) {
        if (isRequired(objectSchema, name) || property.containsKey("default")) {
            return false;
        }
        return placeholder instanceof String && property.containsKey("pattern") || boundOnly(property);
    }

    private static boolean boundOnly(Map<String, Object> property) {
        boolean numeric = "integer".equals(declaredType(property)) || "number".equals(declaredType(property));
        boolean declared = DECLARED_VALUES.stream().anyMatch(property::containsKey);
        return numeric && !declared && (property.containsKey("minimum") || property.containsKey("exclusiveMinimum"));
    }

    private static boolean isRequired(Map<String, Object> objectSchema, String name) {
        return objectSchema.get("required") instanceof List<?> required && required.contains(name);
    }
}
