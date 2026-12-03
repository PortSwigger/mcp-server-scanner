package com.mcpscanner.access.mining;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class SecretValueTest {

    @ParameterizedTest
    @ValueSource(strings = {"eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.sig", "Bearer eyJa.b.", "tokeneyJx-y.z_1.",
            "https://user:pw@host/x", "https://host/x?token=1"})
    void recognisesASecret(String text) {
        assertThat(SecretValue.matches(text)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"note-1", "eyJ.a.b", "eyJa.b", "eyJa..", "https://host/x"})
    void leavesAnOrdinaryValueAlone(String text) {
        assertThat(SecretValue.matches(text)).isFalse();
    }

    @Test
    void aValueOfRepeatedTokenPrefixesIsReadWellUnderASecond() {
        String hostile = "eyJ".repeat(100_000);

        assertTimeoutPreemptively(Duration.ofMillis(900), () -> assertThat(SecretValue.matches(hostile)).isFalse());
    }
}
