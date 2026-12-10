package com.mcpscanner.http.evidence;

import com.mcpscanner.http.ContentEncodings;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Optional;

final class UnpackedBody {

    static final int MAX_DECODED_BYTES = 8 * 1024 * 1024;

    private UnpackedBody() {
    }

    static Optional<byte[]> decoded(byte[] body, String contentEncoding) {
        if (!ContentEncodings.decodes(contentEncoding)) {
            return Optional.empty();
        }
        try (InputStream decoding = ContentEncodings.decoded(new ByteArrayInputStream(body), contentEncoding)) {
            byte[] decoded = decoding.readNBytes(MAX_DECODED_BYTES + 1);
            return decoded.length > MAX_DECODED_BYTES ? Optional.empty() : Optional.of(decoded);
        } catch (IOException undecodable) {
            return Optional.empty();
        }
    }
}
