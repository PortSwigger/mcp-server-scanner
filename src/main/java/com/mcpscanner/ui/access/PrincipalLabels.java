package com.mcpscanner.ui.access;

import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalRole;

import java.util.Optional;

final class PrincipalLabels {

    private PrincipalLabels() {
    }

    static Optional<String> columnTag(Principal principal, boolean baseline, PrincipalRole baselineRole) {
        if (baseline) {
            return Optional.of("baseline");
        }
        int relative = Integer.compare(rank(principal.role()), rank(baselineRole));
        if (relative == 0) {
            return Optional.empty();
        }
        return Optional.of(shortRole(relative < 0 ? PrincipalRole.LOWER : PrincipalRole.HIGHER));
    }

    private static int rank(PrincipalRole role) {
        return switch (role) {
            case LOWER -> 0;
            case PRIMARY, PEER -> 1;
            case HIGHER -> 2;
        };
    }

    static String described(Principal principal) {
        return principal.name() + " (" + role(principal.role()) + ")";
    }

    static String shortRole(PrincipalRole role) {
        return switch (role) {
            case PRIMARY -> "Primary user";
            case PEER -> "peer";
            case LOWER -> "lower";
            case HIGHER -> "higher";
        };
    }

    private static String role(PrincipalRole role) {
        String label = role.label();
        return Character.toUpperCase(label.charAt(0)) + label.substring(1);
    }
}
