package com.mcpscanner.checks.registry;

import com.mcpscanner.checks.api.CheckCatalog;
import com.mcpscanner.checks.api.McpCheck;

import java.util.Map;
import java.util.function.ToIntFunction;
import java.util.stream.Collectors;

public final class SeedCallsPerRun implements ToIntFunction<String> {

    private static final int UNDECLARED = 1;

    private final Map<String, Integer> byCheckName;

    public SeedCallsPerRun(CheckCatalog catalog) {
        this.byCheckName = catalog.all().stream().collect(Collectors.toUnmodifiableMap(
                check -> check.descriptor().issueName(), McpCheck::seedCallsPerRun, Math::max));
    }

    @Override
    public int applyAsInt(String checkName) {
        return byCheckName.getOrDefault(checkName, UNDECLARED);
    }
}
