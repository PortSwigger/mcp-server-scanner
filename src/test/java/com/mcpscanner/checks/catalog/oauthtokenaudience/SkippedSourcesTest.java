package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.checks.api.SkipReason;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SkippedSourcesTest {

    private final SkippedSources skipped = new SkippedSources();

    @Test
    void joinsEverySourcesReasonInOrderUnderItsLabel() {
        skipped.add("refresh", SkipReason.notApplicable("ignored the resource"));
        skipped.add("second client", SkipReason.notApplicable("refused"));

        assertThat(skipped.combined())
                .isEqualTo(SkipReason.notApplicable("refresh: ignored the resource; second client: refused"));
    }

    @Test
    void takesItsKindFromASourceThatCouldNotDecideWhereverItCame() {
        skipped.add("refresh", SkipReason.prerequisiteMissing("no refresh token"));
        skipped.add("second client", SkipReason.notApplicable("refused"));

        assertThat(skipped.combined().kind()).isEqualTo(SkipReason.Kind.PREREQUISITE_MISSING);
    }

    @Test
    void isNotApplicableWhenNoSourceWasTried() {
        assertThat(skipped.combined().kind()).isEqualTo(SkipReason.Kind.NOT_APPLICABLE);
    }
}
