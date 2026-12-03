package com.mcpscanner.checks.shared.auth.oracle;

import com.fasterxml.jackson.databind.node.TextNode;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.time.Duration;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class RefusalTextTest {

    private static final Duration WELL_UNDER_A_SECOND = Duration.ofMillis(900);
    private static final String SPACES = " ".repeat(100_000);

    @ParameterizedTest
    @ValueSource(strings = {
            "Unauthorized", "  403 Forbidden.", "Error: 401 - Unauthorized", "HTTP 403: access denied!",
            "401 [Unauthorized]", "Forbidden: \n", "Forbidden: you may not read this note", "Unauthorized access to note n-1",
            "Unauthorized access -\nnote n-1", "permission denied - \n\n  ", "invalid token\n"})
    void recognisesARefusal(String text) {
        assertThat(RefusalText.refusesBody(text, List.of())).isTrue();
        assertThat(RefusalText.refuses(TextNode.valueOf(text))).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"Here is the note", "Unauthorized\nnote body", "ok: forbidden"})
    void leavesEveryOtherTextAlone(String text) {
        assertThat(RefusalText.refusesBody(text, List.of())).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"unauthorized access%s\nx", "forbidden: %s\n\n%sx", "401%sx", "error%s:%sx"})
    void aHostileReplyIsAnsweredWellUnderASecond(String shape) {
        String hostile = shape.replace("%s", SPACES);

        assertTimeoutPreemptively(WELL_UNDER_A_SECOND, () -> {
            RefusalText.refusesBody(hostile, List.of());
            RefusalText.refuses(TextNode.valueOf(hostile));
        });
    }
}
