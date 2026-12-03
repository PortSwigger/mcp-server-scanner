package com.mcpscanner.ui.widgets;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

class OneShotTasksTest {

    private final OneShotTasks tasks = new OneShotTasks("test-task");

    @AfterEach
    void shutDown() {
        tasks.shutdown();
    }

    @Test
    void runsEachTaskOnANamedDaemonThread() throws Exception {
        CompletableFuture<Thread> ranOn = new CompletableFuture<>();

        tasks.execute(() -> ranOn.complete(Thread.currentThread()));

        Thread thread = ranOn.get(5, TimeUnit.SECONDS);
        assertThat(thread.getName()).isEqualTo("test-task");
        assertThat(thread.isDaemon()).isTrue();
    }

    @Test
    void shutdownInterruptsRunningTasks() throws Exception {
        CompletableFuture<Void> started = new CompletableFuture<>();
        AtomicBoolean interrupted = new AtomicBoolean();
        tasks.execute(() -> {
            started.complete(null);
            try {
                new CountDownLatch(1).await();
            } catch (InterruptedException expected) {
                interrupted.set(true);
            }
        });
        started.get(5, TimeUnit.SECONDS);

        tasks.shutdown();

        await().atMost(Duration.ofSeconds(5)).untilTrue(interrupted);
    }

    @Test
    void tasksAfterShutdownAreDroppedQuietly() {
        AtomicBoolean ran = new AtomicBoolean();
        tasks.shutdown();

        tasks.execute(() -> ran.set(true));

        await().during(Duration.ofMillis(300)).atMost(Duration.ofSeconds(1)).untilFalse(ran);
    }
}
