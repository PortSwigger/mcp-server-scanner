package com.mcpscanner.passive;

import burp.api.montoya.scanner.AuditConfiguration;
import burp.api.montoya.scanner.BuiltInAuditConfiguration;
import burp.api.montoya.scanner.Scanner;
import burp.api.montoya.scanner.audit.Audit;

import java.util.Objects;
import java.util.function.Supplier;

public final class PassiveOnlyAudits implements Supplier<Audit> {

    private final Scanner scanner;

    public PassiveOnlyAudits(Scanner scanner) {
        this.scanner = Objects.requireNonNull(scanner);
    }

    @Override
    public Audit get() {
        return scanner.startAudit(
                AuditConfiguration.auditConfiguration(BuiltInAuditConfiguration.LEGACY_PASSIVE_AUDIT_CHECKS));
    }
}
