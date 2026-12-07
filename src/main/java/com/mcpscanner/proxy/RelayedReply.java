package com.mcpscanner.proxy;

import fi.iki.elonen.NanoHTTPD;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.PrintWriter;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

final class RelayedReply extends NanoHTTPD.Response {

    private final Map<String, List<String>> fieldLines = new HashMap<>();

    private RelayedReply(IStatus status, String mimeType, byte[] body) {
        super(status, mimeType, new ByteArrayInputStream(body), body.length);
    }

    static RelayedReply of(NanoHTTPD.Response encoded) throws IOException {
        return new RelayedReply(encoded.getStatus(), encoded.getMimeType(), encoded.getData().readAllBytes());
    }

    void addHeaderLines(String name, List<String> values) {
        super.addHeader(name, values.get(0));
        fieldLines.put(name, List.copyOf(values));
    }

    @Override
    public void addHeader(String name, String value) {
        fieldLines.remove(name);
        super.addHeader(name, value);
    }

    @Override
    protected void printHeader(PrintWriter writer, String name, String value) {
        for (String line : fieldLines.getOrDefault(name, List.of(value))) {
            super.printHeader(writer, name, line);
        }
    }
}
