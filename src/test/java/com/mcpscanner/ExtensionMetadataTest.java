package com.mcpscanner;

import com.mcpscanner.mcp.ExtensionVersion;
import static org.assertj.core.api.Assertions.assertThat;

import org.junit.jupiter.api.Test;

class ExtensionMetadataTest {

    @Test
    void nameIsTheExpectedExtensionName() {
        assertThat(ExtensionMetadata.NAME).isEqualTo("MCP Server Scanner");
    }

    @Test
    void scannerClientNameIsTheExtensionName() {
        assertThat(ExtensionMetadata.SCANNER_CLIENT_NAME).isEqualTo(ExtensionMetadata.NAME);
    }

    @Test
    void versionIsTheExtensionVersion() {
        assertThat(ExtensionMetadata.VERSION).isEqualTo(ExtensionVersion.CURRENT);
    }
}
