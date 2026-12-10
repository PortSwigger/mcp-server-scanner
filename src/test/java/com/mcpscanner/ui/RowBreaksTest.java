package com.mcpscanner.ui;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class RowBreaksTest {

    @Test
    void aShortLineIsOneRow() {
        assertThat(RowBreaks.of("short", 20, 4)).containsExactly(0, 5);
    }

    @Test
    void wrapsAfterTheLastSpaceThatFitsAndHangsTheRest() {
        assertThat(RowBreaks.of("0123 5678 abcd efgh", 10, 4)).containsExactly(0, 10, 10, 15, 15, 19);
    }

    @Test
    void breaksAWordLongerThanTheRowAnywhere() {
        assertThat(RowBreaks.of("abcdefghij", 6, 2)).containsExactly(0, 6, 6, 10);
    }

    @Test
    void aNewlineStartsAHangingRow() {
        assertThat(RowBreaks.of("first\nsecond", 20, 4)).containsExactly(0, 5, 6, 12);
    }
}
