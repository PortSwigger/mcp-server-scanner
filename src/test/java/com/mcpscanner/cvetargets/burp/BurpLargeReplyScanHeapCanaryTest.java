package com.mcpscanner.cvetargets.burp;

import com.mcpscanner.automation.AuditSnapshot;
import com.mcpscanner.automation.ScanAllCommand;
import com.mcpscanner.client.TransportType;
import com.mcpscanner.cvetargets.environment.Pause;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

@Tag("burp-canary")
class BurpLargeReplyScanHeapCanaryTest {

    private static final int REPLY_BYTES = 3_000_000;
    private static final int LARGE_REPLIES = 1_000;
    private static final long LIVE_BYTES_ALLOWANCE = 256L * 1024 * 1024;
    private static final Duration SCAN_LIMIT = Duration.ofMinutes(15);
    private static final Duration SAMPLE_EVERY = Duration.ofSeconds(10);

    private static HeadlessBurpSession burp;
    private static LargeReplyMcpServer server;

    @BeforeAll
    static void startBurpAndServer() {
        server = LargeReplyMcpServer.start(REPLY_BYTES);
        burp = new HeadlessBurpLauncher(BurpSettings.fromSystemProperties(), Pause.sleeping())
                .start("large-reply-scan-heap-canary", server.endpoint(), () -> false);
    }

    @AfterAll
    static void stopBurpAndServer() {
        if (burp != null) {
            burp.close();
        }
        server.close();
    }

    @ParameterizedTest(name = "send requests through Burp: {0}")
    @ValueSource(booleans = {false, true})
    void burpsLiveHeapStaysFlatWhileAScanReceivesManyLargeToolReplies(boolean throughBurp) throws Exception {
        long baseline = BurpHeap.liveByteArrays(burp.pid());
        int repliesBefore = server.largeReplies();
        burp.automation().scanAll(new ScanAllCommand(server.endpoint(), TransportType.STREAMABLE_HTTP, null,
                Set.of(ScanAllCommand.EVERY_CHECK), List.of(), throughBurp, true, null));
        Instant deadline = Instant.now().plus(SCAN_LIMIT);
        long peak = 0;
        while (server.largeReplies() - repliesBefore < LARGE_REPLIES && !finished() && Instant.now().isBefore(deadline)) {
            Thread.sleep(SAMPLE_EVERY.toMillis());
            long live = BurpHeap.liveByteArrays(burp.pid());
            peak = Math.max(peak, live);
            System.out.printf("through Burp %s: %d large replies, live byte[] %d%n", throughBurp,
                    server.largeReplies() - repliesBefore, live);
        }
        assertThat(server.largeReplies() - repliesBefore).as("large replies the scan received").isPositive();
        assertThat(peak - baseline).as("peak live byte[] growth").isLessThan(LIVE_BYTES_ALLOWANCE);
    }

    private static boolean finished() {
        return burp.automation().audit().map(AuditSnapshot::status).filter("finished"::equalsIgnoreCase).isPresent();
    }
}
