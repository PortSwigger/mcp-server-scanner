package com.mcpscanner.passive;

import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.Scanner;
import burp.api.montoya.scanner.audit.Audit;
import com.mcpscanner.testutil.MontoyaTestFactory;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.MockedStatic;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

class PassiveOnlyAuditsTest {

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @Test
    void startsAnAuditRunningOnlyBurpsPassiveChecks() {
        Scanner scanner = mock(Scanner.class);
        AuditConfiguration passiveOnly = mock(AuditConfiguration.class);
        Audit audit = mock(Audit.class);
        when(scanner.startAudit(passiveOnly)).thenReturn(audit);

        try (MockedStatic<AuditConfiguration> configurations = mockStatic(AuditConfiguration.class)) {
            configurations.when(() -> AuditConfiguration.auditConfiguration(
                    BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS)).thenReturn(passiveOnly);

            assertThat(new PassiveOnlyAudits(scanner).get()).isSameAs(audit);
        }
    }
}
