package com.mcpscanner.cvetargets.burp;

import com.mcpscanner.automation.SendCanaryCommand;
import com.mcpscanner.automation.SendCanaryReport;
import com.mcpscanner.automation.SiteMapIssue;
import com.mcpscanner.cvetargets.environment.Pause;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.awaitility.Awaitility.await;

@Tag("burp-canary")
class BurpPassiveHandOffCanaryTest {

    private static final String EMAIL_DISCLOSED = "Email addresses disclosed";
    private static final Duration PASSIVE_SCAN_LIMIT = Duration.ofSeconds(60);

    private static HeadlessBurpSession burp;
    private static EmailDisclosingOrigin origin;

    @BeforeAll
    static void startBurpAndOrigin() {
        origin = EmailDisclosingOrigin.start();
        burp = new HeadlessBurpLauncher(BurpSettings.fromSystemProperties(), Pause.sleeping())
                .start("passive-hand-off-canary", origin.url(), () -> false);
    }

    @AfterAll
    static void stopBurpAndOrigin() {
        if (burp != null) {
            burp.close();
        }
        origin.close();
    }

    @Test
    void aReplyReceivedOnlyThroughTheExtensionsOwnSendIsPassivelyScannedByBurp() {
        assertThat(issuesFor(origin.url())).as("issues before the extension sent anything").isEmpty();

        SendCanaryReport report = burp.automation().sendCanary(new SendCanaryCommand(origin.url(), 1, 1));
        assertThat(report.unanswered()).isZero();

        await().atMost(PASSIVE_SCAN_LIMIT).pollInterval(Duration.ofSeconds(1)).untilAsserted(() ->
                assertThat(issuesFor(origin.url())).extracting(SiteMapIssue::name).contains(EMAIL_DISCLOSED));
        System.out.println("Passive hand-off issues for " + origin.url() + ": " + issuesFor(origin.url()));
    }

    private static List<SiteMapIssue> issuesFor(String url) {
        return burp.automation().siteMapIssues().stream().filter(issue -> url.startsWith(issue.baseUrl())).toList();
    }
}
