package com.mcpscanner.mcp;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;

import java.io.IOException;

final class TopLevelMethod {

    private static final String METHOD_FIELD = "method";

    private TopLevelMethod() {
    }

    static boolean in(String json) {
        try (JsonParser parser = McpObjectMapper.INSTANCE.getFactory().createParser(json)) {
            return parser.nextToken() == JsonToken.START_OBJECT && hasMethod(parser);
        } catch (IOException unparsable) {
            return false;
        }
    }

    private static boolean hasMethod(JsonParser parser) throws IOException {
        for (JsonToken token = parser.nextToken(); token == JsonToken.FIELD_NAME; token = parser.nextToken()) {
            if (METHOD_FIELD.equals(parser.currentName())) {
                return true;
            }
            parser.nextToken();
            parser.skipChildren();
        }
        return false;
    }
}
