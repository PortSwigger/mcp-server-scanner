package com.mcpscanner.mcp.capability;

import com.fasterxml.jackson.databind.JsonNode;

import java.util.List;

public sealed interface AnswerShape {

    boolean fits(JsonNode result);

    boolean distinctive();

    static AnswerShape arrayAt(String... path) {
        return new ArrayAt(List.of(path));
    }

    static AnswerShape emptyResult() {
        return new EmptyResult();
    }

    record ArrayAt(List<String> path) implements AnswerShape {

        @Override
        public boolean fits(JsonNode result) {
            JsonNode node = result;
            for (String member : path) {
                node = node.path(member);
            }
            return node.isArray();
        }

        @Override
        public boolean distinctive() {
            return true;
        }
    }

    record EmptyResult() implements AnswerShape {

        @Override
        public boolean fits(JsonNode result) {
            return result.isObject();
        }

        @Override
        public boolean distinctive() {
            return false;
        }
    }
}
