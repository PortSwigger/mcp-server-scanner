package com.mcpscanner.ui;

import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.testutil.SwingTree;
import org.junit.jupiter.api.Test;

import javax.swing.JComboBox;
import javax.swing.SwingUtilities;
import java.awt.Graphics2D;
import java.awt.image.BufferedImage;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;

import static com.mcpscanner.logging.RetainedLogEntries.LINES;
import static org.assertj.core.api.Assertions.assertThat;

class LoggerPanelEdtTimeTest {

    private static final long EDT_BUDGET_MILLIS = 100;
    private static final int BURST = 1_000;

    @Test
    void switchingTheFilterOfAFullPanelKeepsTheEdtUnderItsBudget() throws Exception {
        McpEventLog log = new McpEventLog(null);
        fill(log, LINES, 0);
        LoggerPanel panel = new LoggerPanel(log);
        SwingUtilities.invokeAndWait(() -> layOutAndPaint(panel));

        long longest = 0;
        for (LogLevelFilter filter : new LogLevelFilter[] {
                LogLevelFilter.INFO, LogLevelFilter.ERRORS, LogLevelFilter.ALL, LogLevelFilter.WARNINGS}) {
            longest = Math.max(longest, onEdt(() -> {
                levelFilter(panel).setSelectedItem(filter);
                layOutAndPaint(panel);
            }));
        }

        assertThat(longest).isLessThan(EDT_BUDGET_MILLIS);
    }

    @Test
    void aBurstOfAppendsToAFullPanelKeepsTheEdtUnderItsBudget() throws Exception {
        McpEventLog log = new McpEventLog(null);
        fill(log, LINES, 0);
        LoggerPanel panel = new LoggerPanel(log);
        SwingUtilities.invokeAndWait(() -> layOutAndPaint(panel));
        CountDownLatch delivered = new CountDownLatch(BURST);
        log.subscribe(entry -> delivered.countDown());
        CountDownLatch release = new CountDownLatch(1);

        SwingUtilities.invokeLater(() -> awaitQuietly(release));
        fill(log, BURST, LINES);
        assertThat(delivered.await(10, TimeUnit.SECONDS)).isTrue();

        try (EdtDispatchMeter meter = EdtDispatchMeter.install()) {
            release.countDown();
            SwingUtilities.invokeAndWait(() -> layOutAndPaint(panel));
            assertThat(meter.longestMillis()).isLessThan(EDT_BUDGET_MILLIS);
        }
    }

    private static void fill(McpEventLog log, int count, int from) {
        for (int line = from; line < from + count; line++) {
            switch (line % 10) {
                case 0 -> log.info("Scan of tools/call fetch_document started: 17 checks over 3 insertion points, "
                        + "request " + line);
                case 1 -> log.warn("PRM fetch failed for https://mcp.example.test/.well-known/oauth-protected-resource/"
                        + "tenant/" + "a".repeat(120) + "/" + line + ": connection reset by peer");
                case 2 -> log.kept("Check ssrf-address-filter finished on tools/call fetch_document field url: "
                        + "no address filter was shown, https probes skipped " + line);
                default -> log.debug("check sql-error-disclosure on tools/call search_records field query: payload '"
                        + "\" OR 1=1-- sent, reply 200 in 34 ms, no database error text in " + line);
            }
        }
    }

    private static long onEdt(Runnable action) throws Exception {
        long[] elapsed = new long[1];
        SwingUtilities.invokeAndWait(() -> {
            long start = System.nanoTime();
            action.run();
            elapsed[0] = (System.nanoTime() - start) / 1_000_000;
        });
        return elapsed[0];
    }

    private static void layOutAndPaint(LoggerPanel panel) {
        panel.setSize(1000, 400);
        panel.doLayout();
        SwingTree.descendants(panel).forEach(java.awt.Component::doLayout);
        panel.validate();
        BufferedImage image = new BufferedImage(1000, 400, BufferedImage.TYPE_INT_ARGB);
        Graphics2D graphics = image.createGraphics();
        panel.paint(graphics);
        graphics.dispose();
    }

    private static void awaitQuietly(CountDownLatch latch) {
        try {
            latch.await();
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
        }
    }

    private static JComboBox<?> levelFilter(LoggerPanel panel) {
        return SwingTree.descendants(panel).stream().filter(JComboBox.class::isInstance)
                .map(JComboBox.class::cast).findFirst().orElseThrow();
    }
}
