package com.mcpscanner.engine;

public record AfterFinish(int issues, int alreadyReported) {

    public static final AfterFinish NONE = new AfterFinish(0, 0);

    public boolean any() {
        return issues > 0 || alreadyReported > 0;
    }
}
