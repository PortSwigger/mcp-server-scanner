package com.mcpscanner.access.comparison;

import burp.api.montoya.scanner.audit.issues.AuditIssueSeverity;
import com.mcpscanner.checks.api.crossidentity.OperationSeed;

record FailedItem(OperationSeed seed, Finding finding) {

    AuditIssueSeverity severity() {
        return finding.kind().severity(finding.confidence());
    }
}
