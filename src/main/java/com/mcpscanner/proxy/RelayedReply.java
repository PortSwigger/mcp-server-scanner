package com.mcpscanner.proxy;

import fi.iki.elonen.NanoHTTPD;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.OutputStream;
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
        return of(encoded.getStatus(), encoded.getMimeType(), encoded.getData().readAllBytes());
    }

    static RelayedReply of(IStatus status, String mimeType, byte[] body) {
        return new RelayedReply(status, mimeType, body);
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
    protected void send(OutputStream outputStream) {
        super.send(new TrimmedStatusLine(outputStream));
    }

    @Override
    protected void printHeader(PrintWriter writer, String name, String value) {
        for (String line : fieldLines.getOrDefault(name, List.of(value))) {
            super.printHeader(writer, name, line);
        }
    }
}
