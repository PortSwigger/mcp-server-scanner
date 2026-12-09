package com.mcpscanner.checks.catalog.ssrffilterbypass;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ProbeUrlSchemeTest {

    @Test
    void buildsIndependentHttpAndHttpsLoopbackUrls() {
        assertThat(ProbeUrl.loopback("http", "127.0.0.1", 8191).url())
                .isEqualTo("http://127.0.0.1:8191/");
        assertThat(ProbeUrl.loopback("https", "127.0.0.1", 8191).url())
                .isEqualTo("https://127.0.0.1:8191/");
    }
}
