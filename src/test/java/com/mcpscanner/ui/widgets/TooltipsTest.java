package com.mcpscanner.ui.widgets;

import com.formdev.flatlaf.FlatLightLaf;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JToolTip;
import javax.swing.LookAndFeel;
import javax.swing.UIManager;
import javax.swing.UnsupportedLookAndFeelException;
import javax.swing.plaf.FontUIResource;
import java.awt.FontMetrics;

import static org.assertj.core.api.Assertions.assertThat;

class TooltipsTest {

    private static final String LONG = "Replays one authenticated MCP tool call with tokens signed HS256 with an "
            + "unknown key id and an expired claim, then reports whether the server accepted any of them.";

    private LookAndFeel original;

    @BeforeEach
    void useBurpsLookAndFeel() throws UnsupportedLookAndFeelException {
        original = UIManager.getLookAndFeel();
        UIManager.setLookAndFeel(new FlatLightLaf());
    }

    @AfterEach
    void restoreLookAndFeel() throws UnsupportedLookAndFeelException {
        UIManager.put("ToolTip.font", null);
        UIManager.setLookAndFeel(original);
    }

    @Test
    void aLongTooltipShowsOnSeveralLinesEvenWhenBurpDisablesHtmlInTooltips() {
        JToolTip tip = shownAsInBurp(htmlDisabled(new JLabel()));

        assertThat(tip.getClientProperty("html")).isNull();
        assertThat(tip.getPreferredSize().height).isGreaterThanOrEqualTo(2 * lineHeight(tip));
    }

    @Test
    void aLongTooltipShowsNoMarkup() {
        JLabel owner = new JLabel();

        Tooltips.set(owner, LONG);

        assertThat(owner.getToolTipText()).doesNotContain("<");
    }

    @Test
    void aLongTooltipIsNoWiderThanAboutSeventyCharacters() {
        JToolTip tip = shownAsInBurp(new JLabel());

        assertThat(tip.getPreferredSize().width)
                .isLessThan(textWidth(tip, LONG) / 2)
                .isBetween(textWidth(tip, "x".repeat(50)), textWidth(tip, "x".repeat(90)));
    }

    @Test
    void theWrapWidthGrowsWithBurpsFontSize() {
        int atDefaultSize = shownAsInBurp(new JLabel()).getPreferredSize().width;

        UIManager.put("ToolTip.font", new FontUIResource(UIManager.getFont("ToolTip.font").deriveFont(26f)));

        assertThat(shownAsInBurp(new JLabel()).getPreferredSize().width).isGreaterThan(atDefaultSize * 3 / 2);
    }

    @Test
    void aShortTooltipIsSetUnchanged() {
        JLabel owner = new JLabel();

        Tooltips.set(owner, "Required");

        assertThat(owner.getToolTipText()).isEqualTo("Required");
    }

    private static JToolTip shownAsInBurp(JLabel owner) {
        Tooltips.set(owner, LONG);
        JToolTip tip = owner.createToolTip();
        htmlDisabled(tip);
        tip.setTipText(owner.getToolTipText());
        return tip;
    }

    private static <T extends JComponent> T htmlDisabled(T component) {
        return SwingHtmlGuard.disableHtml(component);
    }

    private static int lineHeight(JToolTip tip) {
        return metrics(tip).getHeight();
    }

    private static int textWidth(JToolTip tip, String text) {
        return metrics(tip).stringWidth(text);
    }

    private static FontMetrics metrics(JToolTip tip) {
        return tip.getFontMetrics(tip.getFont());
    }
}
