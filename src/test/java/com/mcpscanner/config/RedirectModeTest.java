package com.mcpscanner.config;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class RedirectModeTest {

    @Test
    void noModeIsLabelledOffBecauseEveryModeFollowsSomeRedirects() {
        assertThat(RedirectMode.values()).extracting(RedirectMode::toString).doesNotContain("Off");
    }

    @Test
    void eachModeDescribesWhatItFollows() {
        assertThat(RedirectMode.METHOD_PRESERVING_SAME_ORIGIN.description()).isEqualTo(
                "Follows only 307 and 308 redirects within the same origin, which keep the method and body.");
        assertThat(RedirectMode.SAME_ORIGIN.description()).isEqualTo("Follows any redirect within the same origin.");
        assertThat(RedirectMode.ALWAYS.description()).isEqualTo(
                "Follows redirects to any origin, which can send your credentials to another site.");
    }
}
