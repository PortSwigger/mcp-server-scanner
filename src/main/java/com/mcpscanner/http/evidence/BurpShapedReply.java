package com.mcpscanner.http.evidence;

import com.mcpscanner.http.ContentEncodings;

import java.net.http.HttpHeaders;
import java.net.http.HttpResponse;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.TreeMap;
import java.util.function.UnaryOperator;

final class BurpShapedReply implements UnaryOperator<ReplyParts> {

    private static final String TRANSFER_ENCODING = "transfer-encoding";
    private static final String CONTENT_LENGTH = "content-length";

    private final HttpResponse<?> response;

    private BurpShapedReply(HttpResponse<?> response) {
        this.response = response;
    }

    static UnaryOperator<ReplyParts> of(HttpResponse<?> response) {
        return new BurpShapedReply(response);
    }

    @Override
    public ReplyParts apply(ReplyParts asRead) {
        Map<String, List<String>> headers = headers();
        List<String> codings = headers.getOrDefault(ContentEncodings.HEADER, List.of());
        if (codings.isEmpty() && !headers.containsKey(TRANSFER_ENCODING)) {
            return asRead;
        }
        Optional<byte[]> decoded = UnpackedBody.decoded(asRead.body(), String.join(", ", codings));
        byte[] body = decoded.orElse(asRead.body());
        Map<String, List<String>> shaped = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        shaped.putAll(headers);
        shaped.remove(TRANSFER_ENCODING);
        shaped.remove(CONTENT_LENGTH);
        if (decoded.isPresent()) {
            shaped.remove(ContentEncodings.HEADER);
        }
        shaped.put(CONTENT_LENGTH, List.of(Integer.toString(body.length)));
        return new ReplyParts(JdkWire.responseHead(response, shaped), body);
    }

    private Map<String, List<String>> headers() {
        HttpHeaders headers = response.headers();
        Map<String, List<String>> named = new TreeMap<>(String.CASE_INSENSITIVE_ORDER);
        if (headers != null) {
            named.putAll(headers.map());
        }
        return named;
    }
}
