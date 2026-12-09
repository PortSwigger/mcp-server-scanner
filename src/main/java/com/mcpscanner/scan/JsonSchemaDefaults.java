package com.mcpscanner.scan;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.node.ObjectNode;
import com.mcpscanner.mcp.McpObjectMapper;

import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;

import static com.mcpscanner.scan.SchemaNodes.argumentObjectSchema;
import static com.mcpscanner.scan.SchemaNodes.asMap;
import static com.mcpscanner.scan.SchemaNodes.mayHoldAnItem;

public final class JsonSchemaDefaults {

    private static final ObjectMapper MAPPER = McpObjectMapper.INSTANCE;
    private static final String EMPTY_ARGUMENTS_JSON = "{}";
    private static final String OVER_LIMITS = "the generated arguments would exceed "
            + GenerationLimits.LARGEST_ARGUMENTS + " characters or " + GenerationLimits.MOST_VALUES + " values";
    private static final String OVERSIZED = OVER_LIMITS + "; each array holds one item and no string is padded";
    private static final String OVERSIZED_EVEN_MINIMAL = OVER_LIMITS
            + " even with one item per array; no arguments are sent";

    private JsonSchemaDefaults() {}

    private record Generated(String json, List<String> clamps) {}

    public static String buildDefaultArgumentsJson(String inputSchemaJson) {
        return generated(inputSchemaJson).json();
    }

    public static List<String> clampNotes(String inputSchemaJson) {
        List<String> clamps = generated(inputSchemaJson).clamps();
        return withheldFields(inputSchemaJson).droppedNote().map(note -> withNote(clamps, note)).orElse(clamps);
    }

    public static ObjectNode defaultArguments(String inputSchemaJson) {
        try {
            JsonNode arguments = MAPPER.readTree(buildDefaultArgumentsJson(inputSchemaJson));
            return arguments instanceof ObjectNode object ? object : MAPPER.createObjectNode();
        } catch (JsonProcessingException | RuntimeException unreadable) {
            return MAPPER.createObjectNode();
        }
    }

    public static Map<ArgumentPath, JsonNode> withheldArguments(String inputSchemaJson) {
        return withheldFields(inputSchemaJson).probed();
    }

    private static WithheldFields withheldFields(String inputSchemaJson) {
        WithheldFields withheld = new WithheldFields();
        try {
            collectWithheld(new DefaultValues(GenerationLimits.CLAMPED),
                    argumentObjectSchema(parseSchema(inputSchemaJson)), new ArgumentPath(List.of()), withheld);
            return withheld;
        } catch (JsonProcessingException | RuntimeException unreadable) {
            return new WithheldFields();
        }
    }

    public static ObjectNode requiredArguments(String inputSchemaJson) {
        ObjectNode arguments = defaultArguments(inputSchemaJson);
        JsonNode schema = readable(inputSchemaJson);
        List<String> kept = new ArrayList<>();
        arguments.fieldNames().forEachRemaining(name -> {
            if (requiredOrDefaulted(schema, name)) {
                kept.add(name);
            }
        });
        arguments.retain(kept);
        return arguments;
    }

    public static Set<String> requiredNames(String inputSchemaJson) {
        Set<String> names = new HashSet<>();
        readable(inputSchemaJson).path("required").forEach(name -> names.add(name.asText()));
        return Set.copyOf(names);
    }

    private static Generated generated(String inputSchemaJson) {
        Map<String, Object> schema;
        try {
            schema = argumentObjectSchema(parseSchema(inputSchemaJson));
        } catch (JsonProcessingException | RuntimeException unreadable) {
            return new Generated(EMPTY_ARGUMENTS_JSON, List.of());
        }
        DefaultValues clamped = new DefaultValues(GenerationLimits.CLAMPED);
        Optional<String> json = written(clamped.objectValue(schema));
        if (json.isPresent()) {
            return new Generated(json.get(), clamped.clamps());
        }
        return written(new DefaultValues(GenerationLimits.MINIMAL).objectValue(schema))
                .map(minimal -> new Generated(minimal, withNote(clamped.clamps(), OVERSIZED)))
                .orElseGet(() -> new Generated(EMPTY_ARGUMENTS_JSON, withNote(clamped.clamps(), OVERSIZED_EVEN_MINIMAL)));
    }

    private static Optional<String> written(Map<String, Object> arguments) {
        if (ArgumentValues.count(arguments) > GenerationLimits.MOST_VALUES) {
            return Optional.empty();
        }
        return BoundedJson.write(arguments, GenerationLimits.LARGEST_ARGUMENTS);
    }

    private static List<String> withNote(List<String> clamps, String note) {
        List<String> notes = new ArrayList<>(clamps);
        notes.add(note);
        return List.copyOf(notes);
    }

    private static void collectWithheld(DefaultValues values, Map<String, Object> objectSchema, ArgumentPath parent,
                                        WithheldFields withheld) {
        values.placeholdersOf(objectSchema).forEach((name, placeholder) -> {
            ArgumentPath path = parent.child(name);
            if (placeholder.withheld()) {
                withheld.offer(path, () -> BoundedJson.write(placeholder.value(), GenerationLimits.LARGEST_ARGUMENTS)
                        .map(JsonSchemaDefaults::readable));
            } else if (placeholder.value() instanceof Map<?, ?> && placeholder.builtFromProperties()) {
                collectWithheld(values, argumentObjectSchema(placeholder.schema()), path, withheld);
            } else if (placeholder.value() instanceof List<?> && placeholder.builtFromProperties()) {
                collectWithheldInItems(values, placeholder.schema(), path, withheld);
            }
        });
    }

    private static void collectWithheldInItems(DefaultValues values, Map<String, Object> arraySchema,
                                               ArgumentPath array, WithheldFields withheld) {
        Map<String, Object> itemSchema = asMap(arraySchema.get("items"));
        if (itemSchema != null && mayHoldAnItem(arraySchema)) {
            collectWithheld(values, argumentObjectSchema(itemSchema), array.firstItem(), withheld);
        }
    }

    private static boolean requiredOrDefaulted(JsonNode schema, String argument) {
        boolean required = false;
        for (JsonNode name : schema.path("required")) {
            required |= name.asText().equals(argument);
        }
        return required || schema.path("properties").path(argument).has("default");
    }

    private static JsonNode readable(String json) {
        try {
            return MAPPER.readTree(json);
        } catch (JsonProcessingException | RuntimeException unreadable) {
            return MAPPER.createObjectNode();
        }
    }

    private static Map<String, Object> parseSchema(String inputSchemaJson) throws JsonProcessingException {
        return MAPPER.readValue(inputSchemaJson, new TypeReference<>() {});
    }
}
