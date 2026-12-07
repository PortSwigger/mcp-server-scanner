package com.mcpscanner.proxy;

import java.io.ByteArrayOutputStream;
import java.io.FilterOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;

final class TrimmedStatusLine extends FilterOutputStream {

    private static final String CRLF = "\r\n";

    private final ByteArrayOutputStream statusLine = new ByteArrayOutputStream();
    private boolean statusLineWritten;

    TrimmedStatusLine(OutputStream out) {
        super(out);
    }

    @Override
    public void write(int b) throws IOException {
        if (statusLineWritten) {
            out.write(b);
            return;
        }
        statusLine.write(b);
        if (b == '\n') {
            out.write(trimmed());
            statusLineWritten = true;
        }
    }

    @Override
    public void write(byte[] bytes, int offset, int length) throws IOException {
        if (statusLineWritten) {
            out.write(bytes, offset, length);
            return;
        }
        for (int i = offset; i < offset + length; i++) {
            write(bytes[i]);
        }
    }

    private byte[] trimmed() {
        return (statusLine.toString(StandardCharsets.ISO_8859_1).strip() + CRLF).getBytes(StandardCharsets.ISO_8859_1);
    }
}
