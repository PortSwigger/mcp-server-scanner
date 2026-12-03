package com.mcpscanner.ui.widgets;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class TooltipTextTest {

    private static final String ZERO_WIDTH_SPACE = "\u200B";
    private static final String LONG = "Replays one authenticated MCP tool call with tokens signed HS256 "
            + "with an unknown key id and an expired claim.";

    private final TooltipText format = new TooltipText();

    @Test
    void shortSingleLineTextIsLeftExactlyAsItIs() {
        assertThat(format.of("Copy the token to the clipboard")).isEqualTo("Copy the token to the clipboard");
    }

    @Test
    void markupCharactersAreShownLiterallyWithoutEntities() {
        assertThat(format.of("a < b & c &lt; <b>bold</b>")).isEqualTo("a < b & c &lt; <b>bold</b>");
    }

    @Test
    void longTextWrapsAtTheLastWordBoundaryWithinSeventyCharacters() {
        assertThat(format.of(LONG)).isEqualTo(
                "Replays one authenticated MCP tool call with tokens signed HS256 with\n"
                        + "an unknown key id and an expired claim.");
    }

    @Test
    void wrappedTextIsPlainTextNotHtml() {
        assertThat(format.of(LONG)).doesNotContain("<html", "<br>", "<body");
    }

    @Test
    void noWrappedLineIsLongerThanSeventyCharactersAndNoWordIsSplit() {
        String text = (LONG + " ").repeat(4).trim();

        String wrapped = format.of(text);

        assertThat(wrapped.lines()).allSatisfy(line -> assertThat(line.length()).isLessThanOrEqualTo(70));
        assertThat(wrapped.replace('\n', ' ')).isEqualTo(text);
    }

    @Test
    void paragraphBreaksAreKept() {
        assertThat(format.of("First line\n\nSecond paragraph")).isEqualTo("First line\n\nSecond paragraph");
    }

    @Test
    void eachParagraphWrapsOnItsOwn() {
        assertThat(format.of("Intro\n" + LONG)).isEqualTo("Intro\n"
                + "Replays one authenticated MCP tool call with tokens signed HS256 with\n"
                + "an unknown key id and an expired claim.");
    }

    @Test
    void carriageReturnLineEndingsAlsoBreakLines() {
        assertThat(format.of("First\r\nSecond\rThird")).isEqualTo("First\nSecond\nThird");
    }

    @Test
    void aTokenLongerThanTheLineIsSplitAcrossLines() {
        String url = "https://mcp.example.com/" + "a".repeat(100);

        String wrapped = format.of("See " + url + " now");

        assertThat(wrapped).isEqualTo("See\n" + url.substring(0, 70) + "\n" + url.substring(70) + " now");
    }

    @Test
    void aLongBlankLineKeepsItsLineBreak() {
        assertThat(format.of("a\n" + " ".repeat(80) + "\nb")).isEqualTo("a\n\nb");
    }

    @Test
    void splittingALongTokenNeverBreaksACharacterInTwo() {
        String emoji = "\uD83D\uDE00";
        String token = "x".repeat(69) + emoji + "y";

        assertThat(format.of(token)).isEqualTo("x".repeat(69) + "\n" + emoji + "y");
    }

    @Test
    void textThatSwingWouldRenderAsHtmlIsNeutralised() {
        assertThat(format.of("<html><img src=x>")).isEqualTo(ZERO_WIDTH_SPACE + "<html><img src=x>");
        assertThat(format.of("  <HTML>bold")).isEqualTo(ZERO_WIDTH_SPACE + "  <HTML>bold");
    }

    @Test
    void htmlLaterInTheTextIsLeftAsIs() {
        assertThat(format.of("Says <html>")).isEqualTo("Says <html>");
    }

    @Test
    void absentOrBlankTextMeansNoTooltip() {
        assertThat(format.of(null)).isNull();
        assertThat(format.of("  ")).isNull();
    }
}
