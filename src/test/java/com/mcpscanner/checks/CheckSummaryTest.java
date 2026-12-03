package com.mcpscanner.checks;

import com.mcpscanner.checks.api.CheckCatalog;
import com.mcpscanner.checks.api.CheckServices;
import com.mcpscanner.checks.registry.ScanCheckRegistry;
import com.mcpscanner.checks.registry.ScanCheckSettings;
import com.mcpscanner.logging.McpEventLog;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class CheckSummaryTest {

    private static final int GLANCEABLE_LENGTH = 120;

    @Test
    void everyCheckHasAOneSentenceSummaryShortEnoughToReadAtAGlance() {
        ScanCheckRegistry registry = new ScanCheckRegistry(CheckCatalog.discover(CheckServices.standalone()),
                mock(ScanCheckSettings.class), McpEventLog.noop());

        assertThat(registry.all()).isNotEmpty().allSatisfy(check -> assertThat(check.descriptor().summary())
                .as(check.descriptor().id())
                .hasSizeLessThanOrEqualTo(GLANCEABLE_LENGTH)
                .endsWith(".")
                .isNotEqualTo(check.descriptor().description()));
    }
}
