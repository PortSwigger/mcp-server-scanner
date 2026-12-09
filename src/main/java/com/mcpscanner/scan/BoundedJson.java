package com.mcpscanner.scan;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.mcpscanner.mcp.McpObjectMapper;

import java.io.IOException;
import java.io.Writer;
import java.util.Optional;

final class BoundedJson {

    private static final ObjectMapper MAPPER = McpObjectMapper.INSTANCE;

    private BoundedJson() {}

    static Optional<String> write(Object value, int largest) {
        CappedWriter writer = new CappedWriter(largest);
        try {
            MAPPER.writeValue(writer, value);
            return Optional.of(writer.toString());
        } catch (IOException | RuntimeException tooLargeOrUnwritable) {
            return Optional.empty();
        }
    }

    private static final class CappedWriter extends Writer {

        private final StringBuilder written = new StringBuilder();
        private final int largest;

        private CappedWriter(int largest) {
            this.largest = largest;
        }

        @Override
        public void write(char[] characters, int offset, int length) throws IOException {
            if (written.length() + length > largest) {
                throw new IOException("over " + largest + " characters");
            }
            written.append(characters, offset, length);
        }

        @Override
        public void flush() {
        }

        @Override
        public void close() {
        }

        @Override
        public String toString() {
            return written.toString();
        }
    }
}
