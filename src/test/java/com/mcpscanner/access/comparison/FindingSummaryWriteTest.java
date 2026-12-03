package com.mcpscanner.access.comparison;

import com.mcpscanner.checks.api.crossidentity.TestPrincipals;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class FindingSummaryWriteTest {

    private static final Finding SIMILAR = Finding.confirmedBy(Set.of(), FindingKind.RESULT_AVAILABLE,
            IdentityFindings.SIMILAR_REPLAY, "observed", TestPrincipals.peer("B"), List.of());

    @Test
    void aTentativeFindingOnAWriteSaysItsReplyCannotCarryTheMarkerNotThatTheMarkerDidNotAppear() {
        String summary = SIMILAR.accessFinding(TestPrincipals.owner(Optional.of("ALICE-MARK")), true).summary();

        assertThat(summary).endsWith("(Tentative — a write's reply cannot carry Primary's private marker)")
                .doesNotContain("did not appear");
    }

    @Test
    void aTentativeFindingOnAReadStillNamesTheMarker() {
        String summary = SIMILAR.accessFinding(TestPrincipals.owner(Optional.of("ALICE-MARK")), false).summary();

        assertThat(summary).endsWith("(Tentative — Primary's private marker did not appear)");
    }
}
