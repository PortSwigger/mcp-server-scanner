package com.mcpscanner.proxy;

import com.mcpscanner.http.ContentEncodings;
import com.mcpscanner.mcp.BoundedBodyReader;

import java.io.ByteArrayInputStream;
import java.io.IOException;

final class IdentityBodies {

    private IdentityBodies() {
    }

    static byte[] decoded(byte[] body, String contentEncoding) throws IOException {
        return ContentEncodings.decodes(contentEncoding)
                ? BoundedBodyReader.readBytes(ContentEncodings.decoded(new ByteArrayInputStream(body), contentEncoding))
                : body;
    }
}
