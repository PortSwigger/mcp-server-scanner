package com.mcpscanner.client;

import com.fasterxml.jackson.core.JacksonException;
import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.core.protocol.McpFlow;
import com.mcpscanner.core.protocol.McpRequestId;
import com.mcpscanner.core.protocol.McpRequests;
import com.mcpscanner.core.protocol.McpSse;
import com.mcpscanner.http.ReceivedExchanges;
import com.mcpscanner.http.evidence.LegacySseExchange;
import com.mcpscanner.http.evidence.WireRecord;
import com.mcpscanner.mcp.BoundedBodyReader;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.mcp.RawSseFrame;

import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;

final class HandingOverSseExchanges implements SseExchangeListener {

    private record AwaitedAnswer(McpRequestId id, WireRecord post) {

        boolean answeredBy(RawSseFrame frame) {
            try {
                return McpSse.reply(frame.text(), id, BoundedBodyReader.MAX_RESPONSE_BYTES) != null;
            } catch (IllegalArgumentException notAReply) {
                return false;
            }
        }
    }

    private final ReceivedExchanges receivedExchanges;
    private final List<AwaitedAnswer> awaited = new CopyOnWriteArrayList<>();

    HandingOverSseExchanges(ReceivedExchanges receivedExchanges) {
        this.receivedExchanges = Objects.requireNonNull(receivedExchanges, "receivedExchanges");
    }

    @Override
    public void messagePosted(SseStreamOpening opening, McpRequests.Request request, SseMessagePost posted) {
        if (!receivedExchanges.accepting()) {
            return;
        }
        Optional<McpRequestId> id = requestId(request.body());
        McpFlow.HttpResponse reply = posted.response();
        if (LegacySseExchange.answeredByItsOwnReply(id.isPresent(), reply.status(), reply.body())) {
            posted.wire().ifPresent(wire -> receivedExchanges.received(() -> List.of(wire.evidence())));
        } else if (reply.successful()) {
            posted.wire().ifPresent(wire -> id.ifPresent(awaitedId -> awaited.add(new AwaitedAnswer(awaitedId, wire))));
        }
    }

    @Override
    public void eventReceived(SseStreamOpening opening, RawSseFrame frame) {
        awaited.stream().filter(answer -> answer.answeredBy(frame)).findFirst()
                .filter(awaited::remove)
                .ifPresent(answer -> receivedExchanges.received(() -> opening.evidenceOf(answer.post(), frame)));
    }

    private static Optional<McpRequestId> requestId(String body) {
        try {
            JsonNode message = McpObjectMapper.INSTANCE.readTree(body);
            return message.has("method") && message.has("id")
                    ? Optional.of(McpRequestId.parse(message.get("id").toString())) : Optional.empty();
        } catch (JacksonException | IllegalArgumentException notAnIdentifiedRequest) {
            return Optional.empty();
        }
    }
}
