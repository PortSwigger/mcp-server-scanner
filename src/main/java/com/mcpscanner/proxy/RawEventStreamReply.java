package com.mcpscanner.proxy;

import burp.api.montoya.http.message.responses.HttpResponse;
import com.mcpscanner.http.ContentEncodings;
import com.mcpscanner.mcp.RawSseFrame;
import com.mcpscanner.mcp.SseFrame;
import com.mcpscanner.mcp.SseFrameReader;
import com.mcpscanner.mcp.SseResponseParser;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.util.Optional;

final class RawEventStreamReply {

    record Relayed(String contentType, byte[] body) {}

    private final JsonRpcIdRewriter idRewriter;

    RawEventStreamReply(JsonRpcIdRewriter idRewriter) {
        this.idRewriter = idRewriter;
    }

    Optional<Relayed> relayed(HttpResponse upstream, String rewrittenBody, String scannerBody) {
        String contentType = upstream.headerValue("Content-Type");
        if (!SseResponseParser.isEventStream(contentType)) {
            return Optional.empty();
        }
        return identityBody(upstream)
                .map(received -> new Relayed(contentType, throughAnswer(received, rewrittenBody, scannerBody)));
    }

    private static Optional<byte[]> identityBody(HttpResponse upstream) {
        try {
            return Optional.of(IdentityBodies.decoded(upstream.body().getBytes(),
                    upstream.headerValue(ContentEncodings.HEADER)));
        } catch (IOException undecodable) {
            return Optional.empty();
        }
    }

    private byte[] throughAnswer(byte[] received, String rewrittenBody, String scannerBody) {
        AnsweringEvent answering = new AnsweringEvent(rewrittenBody);
        SseFrameReader frames = SseResponseParser.eventFrames(new ByteArrayInputStream(received));
        ByteArrayOutputStream relayed = new ByteArrayOutputStream();
        try {
            for (RawSseFrame frame = frames.nextRawFrame(); frame != null; frame = frames.nextRawFrame()) {
                SseFrame event = SseFrame.parse(frame.text());
                if (event.hasData() && answering.answers(event.data())) {
                    relayed.writeBytes(withCallersId(frame.bytes(), rewrittenBody, scannerBody));
                    return relayed.toByteArray();
                }
                relayed.writeBytes(frame.bytes());
            }
        } catch (IOException unframed) {
            return received;
        }
        return received;
    }

    private byte[] withCallersId(byte[] answer, String rewrittenBody, String scannerBody) {
        String event = new String(answer, StandardCharsets.UTF_8);
        String restored = idRewriter.restoreIdInEvent(event, rewrittenBody, scannerBody);
        return restored.equals(event) ? answer : restored.getBytes(StandardCharsets.UTF_8);
    }
}
