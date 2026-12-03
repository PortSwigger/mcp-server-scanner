package com.mcpscanner.checks;

import com.mcpscanner.checks.api.CheckCatalog;
import com.mcpscanner.checks.api.CheckServices;
import com.mcpscanner.checks.registry.ScanCheckRegistry;
import com.mcpscanner.checks.registry.ScanCheckSettings;
import com.mcpscanner.logging.McpEventLog;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class CheckDescriptionBudgetTest {

    private static final int DESCRIPTION_BUDGET = 450;

    @Test
    void everyCheckDescriptionStaysWithinItsBudget() {
        ScanCheckRegistry registry = new ScanCheckRegistry(CheckCatalog.discover(CheckServices.standalone()),
                mock(ScanCheckSettings.class), McpEventLog.noop());

        assertThat(registry.all()).isNotEmpty().allSatisfy(check -> assertThat(check.descriptor().description())
                .as(check.descriptor().id())
                .isNotBlank()
                .hasSizeLessThanOrEqualTo(DESCRIPTION_BUDGET));
    }
}
