package com.mcpscanner.checks.shared.text;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.List;
import java.util.Random;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class LiteralGateTest {

    private static final Pattern KEYWORDS =
            Pattern.compile("\\b(?:not (?:allowed|found)|denied)\\b", Pattern.CASE_INSENSITIVE);
    private static final Pattern ROOT_LINE = Pattern.compile("(?m)^[ \\t]*root:[^:\\n]*:0:0$");
    private static final Pattern STACK_HUNGRY = Pattern.compile("(?:x|y)+root:");
    private static final List<String> SAMPLES = List.of("", "access denied", "Access DENIED.", "undenied",
            "deniedly", "it is Not Allowed here", "not   allowed", "nothing found", "file not found\n",
            "x not founder", "denied denied", "NOT FOUND", "notallowed", "-denied-", "é denied");

    @Test
    void aGateOnMatchStartsAgreesWithFind() {
        LiteralGate gate = LiteralGate.startingWith(KEYWORDS, "not ", "denied");

        for (String sample : SAMPLES) {
            assertThat(gate.foundIn(sample)).as(sample).isEqualTo(KEYWORDS.matcher(sample).find());
        }
    }

    @Test
    void aGateOnContainedLiteralsAgreesWithFindAndResults() {
        LiteralGate gate = LiteralGate.containing(ROOT_LINE, "root:");
        List<String> samples = List.of("", "root:x:0:0", "  root:x:0:0\nbin:x:1:1", "root:x:1:0", "ROOT:x:0:0",
                "a\n\troot::0:0\nroot:y:0:0");

        for (String sample : samples) {
            assertThat(gate.foundIn(sample)).as(sample).isEqualTo(ROOT_LINE.matcher(sample).find());
            assertThat(gate.results(sample).map(MatchResult::group))
                    .as(sample).containsExactlyElementsOf(ROOT_LINE.matcher(sample).results().map(MatchResult::group).toList());
        }
    }

    @Test
    void literalsAreFoundWhateverTheirAsciiCase() {
        assertThat(LiteralGate.containing(Pattern.compile("(?i)\\[core\\]"), "[core]").foundIn("[CoRe]")).isTrue();
    }

    @Test
    void textWithoutALiteralNeverReachesThePattern() {
        String run = "xy".repeat(500_000);

        assertThat(LiteralGate.containing(STACK_HUNGRY, "root:").foundIn(run)).isFalse();
        assertThat(LiteralGate.containing(STACK_HUNGRY, "root:").results(run)).isEmpty();
        assertThat(LiteralGate.startingWith(STACK_HUNGRY, "x").foundIn("z".repeat(1_000_000))).isFalse();
    }

    @Test
    void literalsMustBeLowerCaseAscii() {
        assertThatThrownBy(() -> LiteralGate.containing(ROOT_LINE, "Root:"))
                .isInstanceOf(IllegalArgumentException.class);
        assertThatThrownBy(() -> LiteralGate.containing(ROOT_LINE, "r\u00f6ot:"))
                .isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void replacingAtLiteralsAgreesWithReplaceAll() {
        Pattern field = Pattern.compile("(\\\\?\"([A-Za-z_]*+)\\\\?\"\\s*+:\\s*+)-?\\d++");
        LiteralGate gate = LiteralGate.startingWith(field, "\"", "\\\"");
        String alphabet = "\"\\:aT_ 1-.";
        Random random = new Random(11);
        for (int sample = 0; sample < 5_000; sample++) {
            StringBuilder text = new StringBuilder();
            for (int length = random.nextInt(30); length > 0; length--) {
                text.append(alphabet.charAt(random.nextInt(alphabet.length())));
            }
            assertThat(gate.replaceAll(text.toString(), match -> "<" + match.group(2) + ">")).as(text.toString())
                    .isEqualTo(field.matcher(text).replaceAll(match -> "<" + match.group(2) + ">"));
        }
    }

    @Test
    void foldingLeavesTextWithNonAsciiCaseAlone() {
        LiteralGate gate = LiteralGate.startingWith(KEYWORDS, "denied");

        assertThat(gate.foundIn("\u0130\u0130 access DENIED")).isTrue();
        assertThat(gate.foundIn("\u212Aaccess deni\u0130d")).isFalse();
    }

    @Test
    void onlyAStartingGateCanReplace() {
        assertThatThrownBy(() -> LiteralGate.containing(ROOT_LINE, "root:").replaceAll("root:", match -> ""))
                .isInstanceOf(IllegalStateException.class);
    }

    @Test
    void aRareLiteralIsNotSearchedAgainForEveryCommonOne() {
        LiteralGate gate = LiteralGate.startingWith(Pattern.compile("\\\\?\"x\""), "\"", "\\\"");
        String quotes = "\" ".repeat(400_000);

        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> assertThat(gate.foundIn(quotes)).isFalse());
    }
}
