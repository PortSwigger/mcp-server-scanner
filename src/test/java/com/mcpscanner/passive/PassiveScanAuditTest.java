package com.mcpscanner.passive;

import burp.api.montoya.core.ByteArray;
import burp.api.montoya.http.message.HttpRequestResponse;
import burp.api.montoya.http.message.responses.HttpResponse;
import burp.api.montoya.scanner.audit.Audit;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class PassiveScanAuditTest {

    private static final Duration BOUND = Duration.ofSeconds(5);
    private static final int MB = 1024 * 1024;

    private final McpEventLog eventLog = mock(McpEventLog.class);
    private final RecordingAudit audit = new RecordingAudit();
    private final AtomicInteger auditsStarted = new AtomicInteger();
    private final AtomicBoolean enabled = new AtomicBoolean(true);
    private PassiveScanAudit passive;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @AfterEach
    void tearDown() {
        audit.release();
        if (passive != null) {
            passive.close();
        }
    }

    @Test
    void submitsNothingWhileSwitchedOff() {
        enabled.set(false);
        passive = passiveScanAudit(10);

        passive.received(exchange());
        passive.close();

        assertThat(auditsStarted).hasValue(0);
        assertThat(audit.added).isEmpty();
    }

    @Test
    void startsOnePassiveAuditOnTheFirstExchangeAndAddsEveryExchangeOnTheWorker() {
        passive = passiveScanAudit(10);
        HttpRequestResponse first = exchange();
        HttpRequestResponse second = exchange();
        assertThat(auditsStarted).hasValue(0);

        passive.received(first);
        passive.received(second);

        await().atMost(BOUND).untilAsserted(() -> assertThat(audit.added).containsExactly(first, second));
        assertThat(auditsStarted).hasValue(1);
        assertThat(audit.addingThreads).doesNotContain(Thread.currentThread());
    }

    @Test
    void aFullQueueDropsWithoutBlockingTheCallerAndWarnsOnceWithTheNumberLeftOutWhenTheBacklogDrains()
            throws InterruptedException {
        audit.blockUntilReleased();
        passive = passiveScanAudit(1);
        passive.received(exchange());
        assertThat(audit.entered.await(BOUND.toSeconds(), TimeUnit.SECONDS)).isTrue();
        passive.received(exchange());

        assertTimeoutPreemptively(BOUND, () -> {
            for (int dropped = 0; dropped < 50; dropped++) {
                passive.received(exchange());
            }
        });

        verify(eventLog, never()).warn(anyString());
        audit.release();
        await().atMost(BOUND).untilAsserted(() -> assertThat(audit.added).hasSize(2));
        await().atMost(BOUND).untilAsserted(() -> verify(eventLog, times(1))
                .warn(PassiveScanAudit.leftOutWarning(50, 1, PassiveScanAudit.DEFAULT_BACKLOG_BYTES)));
    }

    @Test
    void aNormalScanBurstOfSmallRepliesWaitsForASlowBurpAndIsHandedOverWhole() throws InterruptedException {
        audit.blockUntilReleased();
        passive = passiveScanAudit(PassiveScanAudit.DEFAULT_CAPACITY);
        passive.received(exchangeOf(4 * 1024));
        assertThat(audit.entered.await(BOUND.toSeconds(), TimeUnit.SECONDS)).isTrue();

        for (int reply = 1; reply < 2_800; reply++) {
            passive.received(exchangeOf(4 * 1024));
        }
        audit.release();

        await().atMost(BOUND).untilAsserted(() -> assertThat(audit.added).hasSize(2_800));
        verify(eventLog, never()).warn(anyString());
    }

    @Test
    void theBacklogKeepsNoMoreReplyBytesThanItsBudgetHowEverManyLargeRepliesArrive() throws InterruptedException {
        audit.blockUntilReleased();
        passive = passiveScanAudit(1_000, 10 * MB);
        passive.received(exchangeOf(3 * MB));
        assertThat(audit.entered.await(BOUND.toSeconds(), TimeUnit.SECONDS)).isTrue();

        for (int reply = 0; reply < 1_000; reply++) {
            passive.received(exchangeOf(3 * MB));
        }

        assertThat(passive.backlogBytes()).isLessThanOrEqualTo(10 * MB);
        audit.release();
        await().atMost(BOUND).untilAsserted(() -> assertThat(audit.added).hasSize(3));
        await().atMost(BOUND).untilAsserted(() -> assertThat(passive.backlogBytes()).isZero());
    }

    @Test
    void repliesLeftOutOfAFullBacklogAreCountedInOneWarningOnceTheBacklogDrains() throws InterruptedException {
        audit.blockUntilReleased();
        passive = passiveScanAudit(1_000, 10 * MB);
        passive.scanStarting();
        passive.received(exchangeOf(3 * MB));
        assertThat(audit.entered.await(BOUND.toSeconds(), TimeUnit.SECONDS)).isTrue();
        for (int reply = 0; reply < 50; reply++) {
            passive.received(exchangeOf(3 * MB));
        }
        verify(eventLog, never()).warn(anyString());

        audit.release();

        await().atMost(BOUND).untilAsserted(() -> assertThat(passive.backlogBytes()).isZero());
        await().atMost(BOUND).untilAsserted(() -> verify(eventLog, times(1))
                .warn(PassiveScanAudit.leftOutWarning(48, 1_000, 10 * MB)));
        verify(eventLog, times(1)).warn(anyString());
    }

    @Test
    void nothingLeftOutMeansNoFallingBehindWarning() {
        passive = passiveScanAudit(10);
        for (int reply = 0; reply < 5; reply++) {
            passive.received(exchangeOf(1024));
        }

        await().atMost(BOUND).untilAsserted(() -> assertThat(audit.added).hasSize(5));
        verify(eventLog, never()).warn(anyString());
    }

    @Test
    void aReplyLargerThanTheWholeBudgetIsLeftOutWhileSmallerOnesStillGetThrough() {
        passive = passiveScanAudit(1_000, 10 * MB);
        HttpRequestResponse small = exchangeOf(MB);

        passive.received(exchangeOf(11 * MB));
        passive.received(small);

        await().atMost(BOUND).untilAsserted(() -> assertThat(audit.added).containsExactly(small));
    }

    @Test
    void anExchangeLargerThanTheExchangeLimitIsNeverHandedToBurpWhileSmallerOnesAre() {
        passive = passiveScanAudit(new HandOverLimits(1_000, 64 * MB, MB));
        HttpRequestResponse withinLimit = exchangeOf(MB);

        passive.received(exchangeOf(MB + 1));
        passive.received(withinLimit);

        await().atMost(BOUND).untilAsserted(() -> assertThat(audit.added).containsExactly(withinLimit));
    }

    @Test
    void byDefaultAThreeMegabyteReplyIsKeptOutOfBurpAndANormalSizedOneIsHandedOver() {
        passive = passiveScanAudit(PassiveScanAudit.DEFAULT_CAPACITY);
        HttpRequestResponse normal = exchangeOf(100 * 1024);

        passive.received(exchangeOf(3_000_000));
        passive.received(normal);

        await().atMost(BOUND).untilAsserted(() -> assertThat(audit.added).containsExactly(normal));
        assertThat(PassiveScanAudit.DEFAULT_EXCHANGE_BYTES).isEqualTo(256L * 1024);
        assertThat(PassiveScanAudit.DEFAULT_BACKLOG_BYTES).isEqualTo(64L * MB);
    }

    @Test
    void anExchangeRepeatingOneAlreadyHandedToBurpIsNotHandedOverAgainEvenInALaterScan() {
        passive = passiveScanAudit(10);
        HttpRequestResponse first = HandedOverExchangesTest.call(1, "/mcp", "s-1", "No note matches probe");
        HttpRequestResponse other = HandedOverExchangesTest.call(2, "/mcp", "s-1", "Contact admin@example.com");

        passive.received(first);
        passive.received(HandedOverExchangesTest.call(3, "/mcp", "s-2", "No note matches probe"));
        passive.scanStarting();
        passive.received(HandedOverExchangesTest.call(4, "/mcp", "s-3", "No note matches probe"));
        passive.received(other);

        await().atMost(BOUND).untilAsserted(() -> assertThat(audit.added).containsExactly(first, other));
    }

    @Test
    void theFallingBehindWarningSaysWhyBurpSlowsAndWhatTheUserCanDo() {
        assertThat(PassiveScanAudit.leftOutWarning(48, 20_000, 64 * MB))
                .contains("48 received exchanges were not passively scanned")
                .contains("Extension driven passive audit")
                .contains("until Burp closes")
                .contains("restart Burp")
                .contains("Passively scan responses the extension receives");
    }

    @Test
    void exchangesOverTheLimitAreWarnedOnceWithTheReasonForEachScan() {
        passive = passiveScanAudit(new HandOverLimits(1_000, 64 * MB, MB));
        passive.scanStarting();
        for (int reply = 0; reply < 50; reply++) {
            passive.received(exchangeOf(3 * MB));
        }
        verify(eventLog, times(1)).warn(PassiveScanAudit.oversizedWarning(MB));

        passive.scanStarting();
        for (int reply = 0; reply < 50; reply++) {
            passive.received(exchangeOf(3 * MB));
        }

        verify(eventLog, times(2)).warn(PassiveScanAudit.oversizedWarning(MB));
        verify(eventLog, never()).warn(org.mockito.ArgumentMatchers.contains("fell behind"));
    }

    @Test
    void closingDeletesTheAuditItStarted() {
        passive = passiveScanAudit(10);
        passive.received(exchange());
        await().atMost(BOUND).untilAsserted(() -> assertThat(audit.added).hasSize(1));

        passive.close();

        assertThat(audit.deleted).isTrue();
    }

    @Test
    void closingBeforeAnyExchangeStartsAndDeletesNothing() {
        passive = passiveScanAudit(10);

        passive.close();

        assertThat(auditsStarted).hasValue(0);
        assertThat(audit.deleted).isFalse();
    }

    @Test
    void anExchangeReceivedAfterClosingIsIgnoredWithoutAWarning() {
        passive = passiveScanAudit(10);
        passive.close();

        passive.received(exchange());

        assertThat(auditsStarted).hasValue(0);
        verify(eventLog, never()).warn(anyString());
    }

    @Test
    void aBurpFailureAddingOneExchangeDoesNotStopLaterOnes() {
        HttpRequestResponse refused = exchange();
        audit.alwaysRefuse(refused);
        passive = passiveScanAudit(10);
        HttpRequestResponse later = exchange();

        passive.received(refused);
        passive.received(later);

        await().atMost(BOUND).untilAsserted(() -> assertThat(audit.added).containsExactly(later));
    }

    @Test
    void anAuditThatRefusesEveryExchangeIsReplacedByAFreshPassiveAuditThatGetsTheExchangeAndLaterOnes() {
        RecordingAudit fresh = new RecordingAudit();
        audit.refuseEverything();
        HttpRequestResponse first = exchange();
        HttpRequestResponse later = exchange();
        passive = passiveScanAudit(10, audit, fresh);

        passive.received(first);
        passive.received(later);

        await().atMost(BOUND).untilAsserted(() -> assertThat(fresh.added).containsExactly(first, later));
        assertThat(auditsStarted).hasValue(2);
        verify(eventLog, times(1)).warn(org.mockito.ArgumentMatchers.startsWith(PassiveScanAudit.AUDIT_RESTARTED));
    }

    @Test
    void eachReplacementOfARefusingAuditIsLogged() {
        RecordingAudit second = new RecordingAudit();
        RecordingAudit third = new RecordingAudit();
        audit.refuseEverything();
        second.refuseEverything();
        passive = passiveScanAudit(10, audit, second, third);

        passive.received(exchange());
        await().atMost(BOUND).untilAsserted(() -> assertThat(auditsStarted).hasValue(2));
        passive.received(exchange());

        await().atMost(BOUND).untilAsserted(() -> assertThat(third.added).hasSize(1));
        verify(eventLog, times(2)).warn(org.mockito.ArgumentMatchers.startsWith(PassiveScanAudit.AUDIT_RESTARTED));
    }

    @Test
    void anAuditStartedAfterCloseReturnedIsDeleted() throws InterruptedException {
        CountDownLatch starting = new CountDownLatch(1);
        CountDownLatch startReleased = new CountDownLatch(1);
        passive = new PassiveScanAudit(enabled::get, () -> {
            starting.countDown();
            awaitUninterruptibly(startReleased);
            auditsStarted.incrementAndGet();
            return audit.mock;
        }, eventLog, 10, Duration.ZERO);
        passive.received(exchange());
        assertThat(starting.await(BOUND.toSeconds(), TimeUnit.SECONDS)).isTrue();

        passive.close();
        startReleased.countDown();

        await().atMost(BOUND).untilAsserted(() -> assertThat(audit.deleted).isTrue());
        assertThat(audit.added).isEmpty();
    }

    @Test
    void anExchangeArrivingWhileClosingIsIgnoredWithoutTheFallingBehindWarning() {
        AtomicBoolean closeOnNextCheck = new AtomicBoolean(true);
        passive = new PassiveScanAudit(() -> {
            if (closeOnNextCheck.getAndSet(false)) {
                passive.close();
            }
            return true;
        }, () -> audit.mock, eventLog, 10);

        passive.received(exchange());

        verify(eventLog, never()).warn(anyString());
        assertThat(audit.added).isEmpty();
    }

    @Test
    void acceptsOnlyWhileSwitchedOnAndOpen() {
        passive = passiveScanAudit(10);
        assertThat(passive.accepting()).isTrue();

        enabled.set(false);
        assertThat(passive.accepting()).isFalse();

        enabled.set(true);
        passive.close();
        assertThat(passive.accepting()).isFalse();
    }

    private PassiveScanAudit passiveScanAudit(int capacity) {
        Supplier<Audit> audits = () -> {
            auditsStarted.incrementAndGet();
            return audit.mock;
        };
        return new PassiveScanAudit(enabled::get, audits, eventLog, capacity);
    }

    private PassiveScanAudit passiveScanAudit(int capacity, long backlogBytes) {
        return passiveScanAudit(new HandOverLimits(capacity, backlogBytes, 16 * MB));
    }

    private PassiveScanAudit passiveScanAudit(HandOverLimits limits) {
        Supplier<Audit> audits = () -> {
            auditsStarted.incrementAndGet();
            return audit.mock;
        };
        return new PassiveScanAudit(enabled::get, audits, eventLog, limits, Duration.ofSeconds(5));
    }

    private PassiveScanAudit passiveScanAudit(int capacity, RecordingAudit... inStartOrder) {
        Supplier<Audit> audits = () -> inStartOrder[Math.min(auditsStarted.getAndIncrement(), inStartOrder.length - 1)]
                .mock;
        return new PassiveScanAudit(enabled::get, audits, eventLog, capacity);
    }

    private static void awaitUninterruptibly(CountDownLatch latch) {
        boolean interrupted = false;
        while (latch.getCount() > 0) {
            try {
                latch.await();
            } catch (InterruptedException ignored) {
                interrupted = true;
            }
        }
        if (interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    private static HttpRequestResponse exchange() {
        return mock(HttpRequestResponse.class);
    }

    private static HttpRequestResponse exchangeOf(int replyBytes) {
        ByteArray bytes = mock(ByteArray.class);
        when(bytes.length()).thenReturn(replyBytes);
        HttpResponse response = mock(HttpResponse.class);
        when(response.toByteArray()).thenReturn(bytes);
        HttpRequestResponse exchange = mock(HttpRequestResponse.class);
        when(exchange.response()).thenReturn(response);
        return exchange;
    }

    private static final class RecordingAudit {

        private final List<HttpRequestResponse> added = new CopyOnWriteArrayList<>();
        private final List<Thread> addingThreads = new CopyOnWriteArrayList<>();
        private final CountDownLatch entered = new CountDownLatch(1);
        private final CountDownLatch released = new CountDownLatch(1);
        private final AtomicBoolean blocking = new AtomicBoolean();
        private final List<HttpRequestResponse> refused = new CopyOnWriteArrayList<>();
        private final AtomicBoolean refusingEverything = new AtomicBoolean();
        private volatile boolean deleted;
        private final Audit mock = mock(Audit.class, invocation -> {
            switch (invocation.getMethod().getName()) {
                case "addRequestResponse" -> add(invocation.getArgument(0));
                case "delete" -> deleted = true;
                default -> { }
            }
            return null;
        });

        void blockUntilReleased() {
            blocking.set(true);
        }

        void alwaysRefuse(HttpRequestResponse exchange) {
            refused.add(exchange);
        }

        void refuseEverything() {
            refusingEverything.set(true);
        }

        void release() {
            released.countDown();
        }

        private void add(HttpRequestResponse exchange) throws InterruptedException {
            addingThreads.add(Thread.currentThread());
            entered.countDown();
            if (blocking.get()) {
                released.await();
            }
            if (refusingEverything.get() || refused.contains(exchange)) {
                throw new IllegalStateException("Burp refused the exchange");
            }
            added.add(exchange);
        }
    }
}
