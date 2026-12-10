package com.mcpscanner.proxy;

import com.mcpscanner.client.ProtocolHttpRequest;
import com.mcpscanner.client.ProtocolHttpResponse;
import com.mcpscanner.client.ProtocolHttpTransport;
import com.mcpscanner.http.ContentEncodings;
import com.mcpscanner.mcp.McpHeaders;

import java.io.IOException;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

public final class ContentDecodingTransport implements ProtocolHttpTransport {

    private static final Set<String> ENCODED_BODY_HEADERS = McpHeaders.caseInsensitive(ContentEncodings.HEADER, "Content-Length");

    private final ProtocolHttpTransport delegate;

    public ContentDecodingTransport(ProtocolHttpTransport delegate) {
        this.delegate = delegate;
    }

    @Override
    public ProtocolHttpResponse send(ProtocolHttpRequest request, Duration timeout)
            throws IOException, InterruptedException {
        ProtocolHttpResponse response = delegate.send(request, timeout);
        String contentEncoding = response.firstHeader(ContentEncodings.HEADER).orElse(null);
        return ContentEncodings.decodes(contentEncoding) ? decoded(response, contentEncoding) : response;
    }

    private static ProtocolHttpResponse decoded(ProtocolHttpResponse response, String contentEncoding)
            throws IOException {
        return new ProtocolHttpResponse(response.status(), identityHeaders(response.headers()),
                ContentEncodings.decoded(response.body(), contentEncoding), response.uri(), response.wire());
    }

    private static Map<String, List<String>> identityHeaders(Map<String, List<String>> headers) {
        Map<String, List<String>> identity = new LinkedHashMap<>(headers);
        identity.keySet().removeIf(name -> name != null && ENCODED_BODY_HEADERS.contains(name));
        return identity;
    }
}
