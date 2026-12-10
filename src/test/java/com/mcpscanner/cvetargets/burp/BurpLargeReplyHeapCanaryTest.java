package com.mcpscanner.cvetargets.burp;

import com.mcpscanner.automation.SendCanaryCommand;
import com.mcpscanner.cvetargets.environment.Pause;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;


import static org.assertj.core.api.Assertions.assertThat;

@Tag("burp-canary")
class BurpLargeReplyHeapCanaryTest {

    private static final int REPLY_BYTES = 3_000_000;
    private static final int BATCH = 100;
    private static final int BATCHES = 10;
    private static final int CONCURRENCY = 16;
    private static final long LIVE_BYTES_ALLOWANCE = 256L * 1024 * 1024;

    private static HeadlessBurpSession burp;
    private static LargeReplyOrigin origin;

    @BeforeAll
    static void startBurpAndOrigin() {
        origin = LargeReplyOrigin.start(REPLY_BYTES);
        burp = new HeadlessBurpLauncher(BurpSettings.fromSystemProperties(), Pause.sleeping())
                .start("large-reply-heap-canary", origin.url(), () -> false);
    }

    @AfterAll
    static void stopBurpAndOrigin() {
        if (burp != null) {
            burp.close();
        }
        origin.close();
    }

    @Test
    void burpsLiveHeapStaysFlatWhileTheExtensionHandsOverManyLargeReplies() throws Exception {
        long baseline = BurpHeap.liveByteArrays(burp.pid());
        for (int batch = 1; batch <= BATCHES; batch++) {
            burp.automation().sendCanary(new SendCanaryCommand(origin.url(), BATCH, CONCURRENCY));
            long live = BurpHeap.liveByteArrays(burp.pid());
            System.out.println("live byte[] after " + batch * BATCH + " replies of " + REPLY_BYTES + " bytes: " + live);
            assertThat(live - baseline).as("live byte[] growth after %d replies", batch * BATCH)
                    .isLessThan(LIVE_BYTES_ALLOWANCE);
        }
    }
}
