package com.mcpscanner.engine;

public record ScanProgress(int planned, int completed, int skipped, int issuesReported, boolean cancelled,
                           int watchedPayloads, int issuesAlreadyReported, AfterFinish afterFinish,
                           int unanswered) {

    public ScanProgress(int planned, int completed, int skipped, int issuesReported, boolean cancelled,
                        int watchedPayloads, int issuesAlreadyReported, AfterFinish afterFinish) {
        this(planned, completed, skipped, issuesReported, cancelled, watchedPayloads, issuesAlreadyReported,
                afterFinish, 0);
    }

    public ScanProgress(int planned, int completed, int skipped, int issuesReported, boolean cancelled,
                        int watchedPayloads, int issuesAlreadyReported) {
        this(planned, completed, skipped, issuesReported, cancelled, watchedPayloads, issuesAlreadyReported,
                AfterFinish.NONE);
    }

    public ScanProgress(int planned, int completed, int skipped, int issuesReported, boolean cancelled,
                        int watchedPayloads) {
        this(planned, completed, skipped, issuesReported, cancelled, watchedPayloads, 0);
    }

    public ScanProgress(int planned, int completed, int skipped, int issuesReported, boolean cancelled) {
        this(planned, completed, skipped, issuesReported, cancelled, 0);
    }
}
