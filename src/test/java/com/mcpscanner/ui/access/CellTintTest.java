package com.mcpscanner.ui.access;

import com.mcpscanner.ui.widgets.Contrast;
import org.junit.jupiter.api.Test;

import java.awt.Color;
import java.util.Arrays;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class CellTintTest {

    private static final List<Color> TABLE_BACKGROUNDS = List.of(Color.WHITE, new Color(0xF2F2F2),
            new Color(0x2B2B2B), new Color(0x1E1F22));

    @Test
    void everyToneButNoneHasAnAccent() {
        assertThat(Arrays.stream(CellTone.values()).filter(tone -> tone.accent().isEmpty()))
                .containsExactly(CellTone.NONE);
    }

    @Test
    void tintedCellsStayReadableOnLightAndDarkTables() {
        for (CellTone tone : CellTone.values()) {
            tone.accent().ifPresent(accent -> TABLE_BACKGROUNDS.forEach(base -> {
                Color background = CellTint.background(base, accent);
                assertThat(background).as("%s on %s", tone, base).isNotEqualTo(base);
                assertThat(Contrast.ratio(CellTint.foreground(accent, background), background))
                        .as("%s on %s", tone, base).isGreaterThanOrEqualTo(4.5);
            }));
        }
    }
}
