package com.mcpscanner.scan;

import com.mcpscanner.mcp.McpToolDefinition;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;

class GeneratedArgumentNotesTest {

    @Test
    void namesEachToolWhoseArgumentsWereReduced() {
        McpToolDefinition huge = tool("search", "{\"type\":\"object\",\"properties\":"
                + "{\"q\":{\"type\":\"string\",\"minLength\":5000}}}");
        McpToolDefinition ordinary = tool("get_note", "{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"string\"}}}");

        assertThat(GeneratedArgumentNotes.of(List.of(huge, ordinary)))
                .containsExactly("Arguments for search were reduced: q: minLength 5000 clamped to 1024");
    }

    @Test
    void namesEachToolWhoseWithheldFieldProbesWereCapped() {
        String properties = IntStream.range(0, 40)
                .mapToObj(i -> "\"p" + i + "\":{\"type\":\"string\",\"pattern\":\"^x$\"}")
                .collect(Collectors.joining(","));

        assertThat(GeneratedArgumentNotes.of(List.of(tool("wide", "{\"type\":\"object\",\"properties\":{"
                + properties + "}}"))))
                .containsExactly("Arguments for wide were reduced: 8 optional fields beyond the first 32 "
                        + "get no probe call of their own");
    }

    private static McpToolDefinition tool(String name, String schema) {
        return new McpToolDefinition(name, "", schema);
    }
}
