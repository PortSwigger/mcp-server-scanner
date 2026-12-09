package com.mcpscanner.access;

import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalRole;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

public record AccessRow(AccessItem item, Principal owner, AccessExpectation expectation, boolean inferred,
                        Map<String, AccessCell> cells, Map<String, AccessCell> synthetic) {

    private static final AccessCell UNLISTED = AccessCell.of(ListingState.NO_LISTING, Optional.empty());

    public AccessRow {
        cells = Collections.unmodifiableMap(new LinkedHashMap<>(cells));
        synthetic = Collections.unmodifiableMap(new LinkedHashMap<>(synthetic));
    }

    public AccessRow(AccessItem item, Principal owner, AccessExpectation expectation, boolean inferred,
                     Map<String, AccessCell> cells, AccessCell anonymous) {
        this(item, owner, expectation, inferred, cells, Map.of(Principal.ANONYMOUS_ID, anonymous));
    }

    public AccessCell anonymous() {
        return synthetic(Principal.ANONYMOUS_ID);
    }

    public AccessCell synthetic(String principalId) {
        return synthetic.getOrDefault(principalId, UNLISTED);
    }

    public AccessCell cell(String principalId) {
        return cells.get(principalId);
    }

    public boolean ownedBy(Principal principal) {
        return owner.id().equals(principal.id());
    }

    public boolean unconfirmedSameResult(Principal principal) {
        AccessCell cell = cells.get(principal.id());
        return cell != null && !ownedBy(principal) && cell.unreportedSameResult()
                && (expectation.forbids(principal.role()) || inferred && principal.role() == PrincipalRole.LOWER);
    }

    public boolean unconfirmedSameResult(List<Principal> principals) {
        return principals.stream().anyMatch(this::unconfirmedSameResult);
    }

    public boolean unconfirmedSyntheticSameResult(String principalId) {
        return expectation != AccessExpectation.SHARED_BY_DESIGN && synthetic(principalId).unreportedSameResult();
    }

    public boolean unconfirmedSyntheticSameResult() {
        return synthetic.keySet().stream().anyMatch(this::unconfirmedSyntheticSameResult);
    }

    public long anomalies() {
        return allCells().filter(AccessCell::anomaly).count();
    }

    public boolean reported() {
        return allCells().anyMatch(AccessCell::reported);
    }

    public long possibleFindings() {
        return cells.values().stream().filter(this::possibleLeak).count();
    }

    public boolean possibleLeak(AccessCell cell) {
        return expectation != AccessExpectation.SHARED_BY_DESIGN && cell.possible();
    }

    public boolean checked() {
        return allCells().anyMatch(AccessCell::checked);
    }

    private Stream<AccessCell> allCells() {
        return Stream.concat(cells.values().stream(), synthetic.values().stream());
    }
}
