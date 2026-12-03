package com.mcpscanner.ui.access;

import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.identity.AnonymousComparison;
import com.mcpscanner.ui.widgets.ShortenedNames;

import java.util.List;

final class CheckAccessScope {

    private static final int NAMED_USERS = 3;

    private CheckAccessScope() {
    }

    static String describe(int ticked, int total, Principal primary, List<Principal> compared) {
        return items(ticked, total) + " · " + primary.name() + " vs "
                + AnonymousComparison.alongside(comparedNames(compared));
    }

    private static String items(int ticked, int total) {
        String noun = total == 1 ? " item" : " items";
        return ticked == total ? total + noun : ticked + " of " + total + noun;
    }

    private static String comparedNames(List<Principal> compared) {
        return ShortenedNames.of(compared.stream().map(Principal::name).toList(), NAMED_USERS);
    }
}
