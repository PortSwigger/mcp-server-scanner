package com.mcpscanner.scan;

public record ScanActivity(int burpAudits, int auditRequests, int mcpOnlyScans, int probesRun, int issues,
                           boolean issuesCounted) {

    private static final ScanActivity IDLE = new ScanActivity(0, 0, 0, 0, 0);

    public ScanActivity(int burpAudits, int auditRequests, int mcpOnlyScans, int probesRun, int issues) {
        this(burpAudits, auditRequests, mcpOnlyScans, probesRun, issues, true);
    }

    public static ScanActivity idle() {
        return IDLE;
    }

    public static ScanActivity burpAudit(int requests, int issues) {
        return new ScanActivity(1, requests, 0, 0, issues);
    }

    public static ScanActivity burpAuditWithoutIssueCount(int requests) {
        return new ScanActivity(1, requests, 0, 0, 0, false);
    }

    public static ScanActivity mcpOnlyScan(int probesRun, int issues) {
        return new ScanActivity(0, 0, 1, probesRun, issues);
    }

    public ScanActivity plus(ScanActivity other) {
        return new ScanActivity(burpAudits + other.burpAudits, auditRequests + other.auditRequests,
                mcpOnlyScans + other.mcpOnlyScans, probesRun + other.probesRun, issues + other.issues,
                issuesCounted && other.issuesCounted);
    }

    ScanActivity withAuditRequests(int requests) {
        return new ScanActivity(burpAudits, requests, mcpOnlyScans, probesRun, issues, issuesCounted);
    }

    public boolean isIdle() {
        return burpAudits == 0 && mcpOnlyScans == 0;
    }
}
