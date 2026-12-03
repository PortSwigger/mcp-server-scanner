package com.mcpscanner.http.evidence;

import java.net.http.HttpResponse;
import java.util.List;

public final class LegacySseExchange {

    private LegacySseExchange() {
    }

    public static List<WireRecord> answered(WireRecord post, HttpResponse<?> stream, byte[] event) {
        return List.of(post, WireRecord.streamEvent(stream, event));
    }

    public static boolean answeredByItsOwnReply(boolean identified, int status, String reply) {
        return !successful(status) || !identified && !acknowledgement(status, reply);
    }

    private static boolean successful(int status) {
        return status >= 200 && status < 300;
    }

    private static boolean acknowledgement(int status, String reply) {
        return status == 202 || reply == null || reply.isBlank();
    }
}
