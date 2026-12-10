package com.mcpscanner.scan;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.mcp.LaunchedSelections;

import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;

public final class SelectionRememberingScans implements Consumer<List<HttpRequestResponse>> {

    private final EngineScans scans;
    private final LaunchedSelections selections;

    public SelectionRememberingScans(EngineScans scans, LaunchedSelections selections) {
        this.scans = Objects.requireNonNull(scans);
        this.selections = Objects.requireNonNull(selections);
    }

    @Override
    public void accept(List<HttpRequestResponse> bases) {
        selections.beginScan();
        Runnable forget = selections.remember(bases.stream().map(base -> base.request().bodyToString()).toList());
        try {
            scans.start(bases).completion().whenComplete((progress, failure) -> forget.run());
        } catch (RuntimeException failure) {
            forget.run();
            throw failure;
        }
    }
}
