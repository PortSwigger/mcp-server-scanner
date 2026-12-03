package com.mcpscanner.proxy;

import com.mcpscanner.http.ReceivedExchanges;
import com.mcpscanner.http.evidence.LegacySseExchange;

import java.util.Objects;

final class LegacySseHandOver {

    private final ReceivedExchanges receivedExchanges;

    LegacySseHandOver(ReceivedExchanges receivedExchanges) {
        this.receivedExchanges = Objects.requireNonNull(receivedExchanges);
    }

    void ownReply(String jsonBody, MessagePostResult posted) {
        if (receivedExchanges.accepting() && LegacySseExchange.answeredByItsOwnReply(
                SseReplyDispatcher.requestId(jsonBody) != null, posted.statusCode(), posted.body())) {
            receivedExchanges.received(posted.exchange()::evidence);
        }
    }

    void answeredOnStream(RecordedExchange answered) {
        receivedExchanges.received(answered::evidence);
    }
}
