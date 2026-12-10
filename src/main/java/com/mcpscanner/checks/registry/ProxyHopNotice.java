package com.mcpscanner.checks.registry;

import burp.api.montoya.scanner.audit.issues.AuditIssue;
import com.mcpscanner.checks.api.CheckLog;
import com.mcpscanner.checks.shared.scancontext.CurrentScan;
import com.mcpscanner.mcp.ScannerSentinels;

import java.util.List;

final class ProxyHopNotice {

    private static final String NOTICE = "issue evidence shows the proxy's reply";

    private ProxyHopNotice() {
    }

    static void noteStillProxied(List<AuditIssue> issues, CheckLog log) {
        long stillProxied = issues.stream().flatMap(issue -> issue.requestResponses().stream())
                .filter(item -> item != null && item.response() != null)
                .filter(item -> item.response().hasHeader(ScannerSentinels.EXCHANGE_HEADER)).count();
        if (stillProxied == 0) {
            return;
        }
        String line = stillProxied + (stillProxied == 1 ? " exchange" : " exchanges") + " in this check's issue evidence "
                + (stillProxied == 1 ? "shows" : "show") + " the reply as the extension's proxy passed it to"
                + " Burp, not the server's raw reply, because the server's exchange was no longer stored."
                + " The finding is unaffected. To see the raw reply, send the issue's request to Repeater.";
        log.firstAtWarn(CurrentScan::firstNotice, NOTICE, line);
    }
}
