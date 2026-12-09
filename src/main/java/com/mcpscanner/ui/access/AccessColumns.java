package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessSnapshot;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.checks.api.PrincipalRole;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

record AccessColumns(Set<String> usersWithoutIds, Set<String> usersNotSignedIn) {

    static final String NOT_SIGNED_IN = "could not sign in";

    AccessColumns {
        usersWithoutIds = Set.copyOf(usersWithoutIds);
        usersNotSignedIn = Set.copyOf(usersNotSignedIn);
    }

    static AccessColumns plain() {
        return new AccessColumns(Set.of(), Set.of());
    }

    List<AccessColumn> of(AccessSnapshot snapshot) {
        List<AccessColumn> columns = new ArrayList<>(List.of(new AccessColumn.Tick(),
                new AccessColumn.Result(), new AccessColumn.Item()));
        PrincipalRole baselineRole = snapshot.baseline().map(Principal::role).orElse(PrincipalRole.PRIMARY);
        snapshot.baseline().ifPresent(baseline -> columns.add(identity(snapshot, baseline, true, baselineRole)));
        snapshot.comparedIdentities()
                .forEach(principal -> columns.add(identity(snapshot, principal, false, baselineRole)));
        columns.addAll(List.of(new AccessColumn.Anonymous(), new AccessColumn.FakeToken(), new AccessColumn.Spacer()));
        return columns;
    }

    private AccessColumn.Identity identity(AccessSnapshot snapshot, Principal principal, boolean baseline,
                                           PrincipalRole baselineRole) {
        List<String> problems = new ArrayList<>();
        if (usersNotSignedIn.contains(principal.id())) {
            problems.add(NOT_SIGNED_IN);
        }
        sameLoginAs(snapshot, principal).ifPresent(other -> problems.add("same login as " + other.name()));
        if (usersWithoutIds.contains(principal.id())) {
            problems.add(AccessColumn.Identity.NO_IDS);
        }
        return new AccessColumn.Identity(principal, baseline, baselineRole, problems);
    }

    private static Optional<Principal> sameLoginAs(AccessSnapshot snapshot, Principal principal) {
        return snapshot.rows().stream().map(row -> row.cell(principal.id())).filter(Objects::nonNull)
                .flatMap(cell -> cell.sameCredentialsAs().stream()).findFirst();
    }
}
