package com.mcpscanner.http;

import java.io.IOException;
import java.io.InputStream;
import java.util.Locale;
import java.util.zip.GZIPInputStream;
import java.util.zip.InflaterInputStream;

public final class ContentEncodings {

    public static final String HEADER = "Content-Encoding";

    private ContentEncodings() {
    }

    public static boolean decodes(String contentEncoding) {
        return isGzip(contentEncoding) || isDeflate(contentEncoding);
    }

    public static InputStream decoded(InputStream body, String contentEncoding) throws IOException {
        if (isGzip(contentEncoding)) {
            return new GZIPInputStream(body);
        }
        return isDeflate(contentEncoding) ? new InflaterInputStream(body) : body;
    }

    private static boolean isGzip(String contentEncoding) {
        String coding = normalised(contentEncoding);
        return coding.equals("gzip") || coding.equals("x-gzip");
    }

    private static boolean isDeflate(String contentEncoding) {
        return normalised(contentEncoding).equals("deflate");
    }

    private static String normalised(String contentEncoding) {
        return contentEncoding == null ? "" : contentEncoding.strip().toLowerCase(Locale.ROOT);
    }
}
