package com.mcpscanner.proxy;

import com.mcpscanner.mcp.BoundedBodyReader;
import org.junit.jupiter.api.Test;

import java.nio.ByteBuffer;
import java.util.List;
import java.util.concurrent.Flow;

import static org.assertj.core.api.Assertions.assertThat;

class BoundedPostBodySubscriberTest {

    @Test
    void aBodyOverTheLimitFailsWithTheReplyLimitMessage() {
        BoundedPostBodySubscriber subscriber = new BoundedPostBodySubscriber();
        subscriber.onSubscribe(new Flow.Subscription() {
            @Override public void request(long n) {}
            @Override public void cancel() {}
        });

        subscriber.onNext(List.of(ByteBuffer.allocate(BoundedBodyReader.MAX_RESPONSE_BYTES + 1)));

        assertThat(subscriber.getBody().toCompletableFuture())
                .failsWithin(java.time.Duration.ofSeconds(5))
                .withThrowableThat()
                .havingRootCause()
                .withMessage("Reply is larger than the 8388608-byte reply limit");
    }
}
