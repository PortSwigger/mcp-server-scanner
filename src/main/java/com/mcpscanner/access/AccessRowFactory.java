package com.mcpscanner.access;

import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.checks.api.AccessItemKey;
import com.mcpscanner.checks.api.CredentialCopies;
import com.mcpscanner.checks.api.Principal;

import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

final class AccessRowFactory {

    private final AccessExpectations expectations;
    private final AccessOutcomes outcomes;

    AccessRowFactory(AccessExpectations expectations, AccessOutcomes outcomes) {
        this.expectations = expectations;
        this.outcomes = outcomes;
    }

    AccessRow row(ListedItem listed, List<Principal> principals, List<Principal> synthetic) {
        AccessItemKey key = listed.item().key();
        Optional<AccessExpectation> stored = expectations.stored(key);
        CredentialCopies copies = new CredentialCopies(listed.owner(), principals);
        AccessExpectation expectation = stored.orElseGet(() -> ExpectationInference.infer(listed, principals, copies));
        Map<String, AccessCell> cells = new LinkedHashMap<>();
        principals.forEach(principal -> cells.put(principal.id(),
                cell(listed, principal, copies.originalOf(principal))));
        Map<String, AccessCell> syntheticCells = new LinkedHashMap<>();
        synthetic.forEach(principal -> syntheticCells.put(principal.id(), recordedCell(listed, principal)));
        return new AccessRow(listed.item(), listed.owner(), expectation, stored.isEmpty(), cells, syntheticCells);
    }

    private AccessCell cell(ListedItem listed, Principal principal, Optional<Principal> original) {
        if (original.isPresent()) {
            return new AccessCell(listed.listing(principal), Optional.empty(), List.of(), original);
        }
        return recordedCell(listed, principal);
    }

    private AccessCell recordedCell(ListedItem listed, Principal principal) {
        AccessItemKey key = listed.item().key();
        return new AccessCell(listed.listing(principal), outcomes.outcome(key, principal.id()),
                outcomes.findings(key, principal.id()), Optional.empty())
                .withNotComparedReason(outcomes.notCompared(key));
    }
}
