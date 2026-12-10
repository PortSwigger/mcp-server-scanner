package com.mcpscanner.mcp;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ExtensionVersionTest {

    @Test
    void thePackagedVersionIsUsedWhenPresent() {
        assertThat(ExtensionVersion.resolve("2.3.1")).isEqualTo("2.3.1");
    }

    @Test
    void withoutAPackagedVersionTheVersionIsUnknownRatherThanAStaleNumber() {
        assertThat(ExtensionVersion.resolve(null)).isEqualTo("unknown");
        assertThat(ExtensionVersion.resolve(" ")).isEqualTo("unknown");
    }
}
