package com.mcpscanner.checks.shared.auth.oracle;

import com.fasterxml.jackson.databind.node.TextNode;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class CredentialRequirementTextTest {

    @ParameterizedTest
    @ValueSource(strings = {"Unauthorized", "list failed: unauthorized.", "line one\n  Unauthorized !\nline three",
            "x:\n\tunauthorised\r\nmore", "Unauthorized \u2028next"})
    void readsABareUnauthorizedLine(String text) {
        assertThat(CredentialRequirementText.statedIn(TextNode.valueOf(text))).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"unauthorized user list", "Unauthorized. Retry", "the unauthorized"})
    void leavesUnauthorizedInsideASentenceAlone(String text) {
        assertThat(CredentialRequirementText.statedIn(TextNode.valueOf(text))).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"unauthorized%sx", "%sx"})
    void aHostileTextIsReadWellUnderASecond(String shape) {
        String hostile = shape.replace("%s", shape.startsWith("%s") ? "\n".repeat(100_000) : " ".repeat(100_000));

        assertTimeoutPreemptively(Duration.ofMillis(900),
                () -> CredentialRequirementText.statedIn(TextNode.valueOf(hostile)));
    }
}
