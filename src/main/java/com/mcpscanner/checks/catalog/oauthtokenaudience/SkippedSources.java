package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.checks.api.SkipReason;

import java.util.ArrayList;
import java.util.List;
import java.util.stream.Collectors;

final class SkippedSources {

    private static final SkipReason.Kind UNDECIDED = SkipReason.Kind.NOT_APPLICABLE;

    private final List<SkipReason> reasons = new ArrayList<>();

    void add(String source, SkipReason reason) {
        reasons.add(new SkipReason(reason.kind(), source + ": " + reason.detail()));
    }

    SkipReason combined() {
        if (reasons.isEmpty()) {
            return SkipReason.notApplicable("no source of a token issued for someone else applies");
        }
        return new SkipReason(kind(), reasons.stream().map(SkipReason::detail).collect(Collectors.joining("; ")));
    }

    private SkipReason.Kind kind() {
        return reasons.stream().map(SkipReason::kind).filter(kind -> kind != UNDECIDED).findFirst()
                .orElse(UNDECIDED);
    }
}
