package com.mcpscanner.mcp;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;

public final class BoundedBodyReader {

    public static final int MAX_RESPONSE_BYTES = 8 * 1024 * 1024;
    public static final String OVERSIZED_REPLY = "Reply is larger than the " + MAX_RESPONSE_BYTES + "-byte reply limit";
    private static final int READ_CHUNK_BYTES = 8 * 1024;

    private BoundedBodyReader() {
    }

    public static String readUtf8(InputStream body) throws IOException {
        return new String(readBytes(body), StandardCharsets.UTF_8);
    }

    public static byte[] readBytes(InputStream body) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream();
        byte[] chunk = new byte[READ_CHUNK_BYTES];
        int totalRead = 0;
        int n;
        while ((n = body.read(chunk)) != -1) {
            totalRead += n;
            if (totalRead > MAX_RESPONSE_BYTES) {
                throw oversizedResponse();
            }
            buffer.write(chunk, 0, n);
        }
        return buffer.toByteArray();
    }

    public static IOException oversizedResponse() {
        return new IOException(OVERSIZED_REPLY);
    }
}
