package com.mcpscanner.mcp;

import org.junit.jupiter.api.Test;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

class ReleaseVersionTest {

    private static final String RELEASE = "2.3.1";
    private static final Pattern BUILD_VERSION = Pattern.compile("(?m)^version = '([^']+)'$");

    @Test
    void theBuildPackagesTheReleaseVersion() throws IOException {
        assertThat(buildVersion()).isEqualTo(RELEASE);
    }

    @Test
    void theReadmeNamesTheJarTheBuildProduces() throws IOException {
        assertThat(Files.readString(Path.of("README.md")))
                .contains("build/libs/mcp-server-scanner-extension-" + buildVersion() + "-all.jar");
    }

    private static String buildVersion() throws IOException {
        Matcher matcher = BUILD_VERSION.matcher(Files.readString(Path.of("build.gradle")));
        assertThat(matcher.find()).isTrue();
        return matcher.group(1);
    }
}
