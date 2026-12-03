package com.mcpscanner.access;

import com.mcpscanner.checks.api.Principal;

import java.util.Arrays;
import java.util.Comparator;
import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

public record AccessSnapshot(boolean connected, List<Principal> principals, List<AccessRow> rows,
                             String baselineId) {

    public AccessSnapshot {
        principals = List.copyOf(principals);
        rows = List.copyOf(rows);
    }

    public AccessSnapshot(boolean connected, List<Principal> principals, List<AccessRow> rows) {
        this(connected, principals, rows, Principal.PRIMARY_ID);
    }

    public Optional<Principal> baseline() {
        return principals.stream().filter(principal -> principal.id().equals(baselineId)).findFirst();
    }

    public List<AccessRow> rows(AccessFilter filter) {
        return rows.stream().filter(row -> filter.shows(result(row)))
                .sorted(Comparator.comparing(this::result)).toList();
    }

    public AccessResult result(AccessRow row) {
        return AccessResult.of(row, principals);
    }

    public Map<AccessResult, Long> counts() {
        Map<AccessResult, Long> counts = new EnumMap<>(AccessResult.class);
        Arrays.stream(AccessResult.values()).forEach(result -> counts.put(result, 0L));
        rows.forEach(row -> counts.merge(result(row), 1L, Long::sum));
        return counts;
    }

    public List<Principal> comparedIdentities() {
        return principals.stream().filter(principal -> !principal.id().equals(baselineId)).toList();
    }

    public long anomalies() {
        return rows.stream().mapToLong(AccessRow::anomalies).sum();
    }

    public long rowsWithIssues() {
        return rows.stream().filter(AccessRow::reported).count();
    }

    public List<AccessRow> unconfirmedSameResults() {
        return rows.stream().filter(row -> row.unconfirmedSameResult(principals)).toList();
    }

    public boolean checked() {
        return rows.stream().anyMatch(AccessRow::checked);
    }
}
