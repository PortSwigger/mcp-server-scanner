package com.mcpscanner.logging;

public final class NewIssues {

    private NewIssues() {
    }

    public static String summary(int added, int alreadyReported) {
        return of(added, alreadyReported) + alreadyReported(alreadyReported);
    }

    public static String of(int added, int alreadyReported) {
        return Counted.of(added, alreadyReported == 0 ? "issue" : "new issue");
    }

    public static String alreadyReported(int alreadyReported) {
        return alreadyReported == 0 ? "" : " (" + alreadyReported + " already reported)";
    }
}
