package com.mcpscanner.checks.registry;

import com.mcpscanner.checks.api.CheckCatalog;
import com.mcpscanner.checks.api.CheckServices;
import com.mcpscanner.checks.api.McpCheck;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SeedCallsPerRunTest {

    private CheckCatalog catalog;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
        catalog = CheckCatalog.discover(CheckServices.standalone());
    }

    @Test
    void namesEachCatalogCheckByItsIssueNameAndGivesTheCallsItDeclares() {
        SeedCallsPerRun calls = new SeedCallsPerRun(catalog);
        McpCheck traversal = catalog.find("file-traversal").orElseThrow();
        McpCheck audience = catalog.find("oauth-token-audience").orElseThrow();

        assertThat(calls.applyAsInt(traversal.descriptor().issueName())).isEqualTo(traversal.seedCallsPerRun())
                .isGreaterThan(1);
        assertThat(calls.applyAsInt(audience.descriptor().issueName())).isZero();
    }

    @Test
    void aCheckItDoesNotKnowCallsTheSeedOncePerRun() {
        assertThat(new SeedCallsPerRun(catalog).applyAsInt("Burp's own check")).isEqualTo(1);
    }
}
