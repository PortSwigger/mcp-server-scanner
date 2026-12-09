package com.mcpscanner.access.comparison;

final class RollupThreshold {

    static final int MIN_FAILED = 2;
    static final int MIN_FAILED_WHEN_PARTIAL = 3;
    static final double MIN_FAILED_SHARE_WHEN_PARTIAL = 0.8;

    private RollupThreshold() {
    }

    static boolean rollsUp(int failed, int compared) {
        return failed >= MIN_FAILED && (failed == compared || mostlyFailed(failed, compared));
    }

    private static boolean mostlyFailed(int failed, int compared) {
        return failed >= MIN_FAILED_WHEN_PARTIAL && failed >= MIN_FAILED_SHARE_WHEN_PARTIAL * compared;
    }
}
