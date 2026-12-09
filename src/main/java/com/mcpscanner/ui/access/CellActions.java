package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessResult;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalRole;

import java.util.Optional;

record CellActions(boolean notAProblem, Optional<AccessExpectation> refusal, Optional<Principal> pairWith) {

    static final CellActions NONE = new CellActions(false, Optional.empty(), Optional.empty());

    static CellActions of(AccessRow row, AccessResult result, AccessColumn column) {
        boolean notAProblem = result.problem() && row.expectation() != AccessExpectation.SHARED_BY_DESIGN;
        if (!(column instanceof AccessColumn.Identity identity)) {
            return new CellActions(notAProblem, Optional.empty(), Optional.empty());
        }
        Principal principal = identity.principal();
        return new CellActions(notAProblem, refusal(row, principal), pairWith(row, principal));
    }

    static AccessExpectation refusing(PrincipalRole role) {
        return switch (role) {
            case LOWER -> AccessExpectation.NOT_LOWER;
            case PRIMARY, PEER -> AccessExpectation.HIGHER_ONLY;
            case HIGHER -> AccessExpectation.OWNER_ONLY;
        };
    }

    private static Optional<AccessExpectation> refusal(AccessRow row, Principal principal) {
        return row.unconfirmedSameResult(principal) && !row.expectation().forbids(principal.role())
                ? Optional.of(refusing(principal.role())) : Optional.empty();
    }

    private static Optional<Principal> pairWith(AccessRow row, Principal principal) {
        return row.ownedBy(principal) || row.cell(principal.id()).sameCredentialsAs().isPresent()
                ? Optional.empty() : Optional.of(principal);
    }
}
