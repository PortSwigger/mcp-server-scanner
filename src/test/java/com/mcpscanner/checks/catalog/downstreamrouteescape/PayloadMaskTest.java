package com.mcpscanner.checks.catalog.downstreamrouteescape;

import org.junit.jupiter.api.Test;

import java.util.Random;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;

class PayloadMaskTest {

    private final PayloadMask mask = new PayloadMask();

    @Test
    void echoedTraversalAndControlValuesMaskToTheSameText() {
        assertThat(mask.mask("You sent ../../", "../../")).isEqualTo(mask.mask("You sent .../.../", ".../.../"));
    }

    @Test
    void normalisedPathOutputMasksToTheSameTextAcrossDotCounts() {
        assertThat(mask.mask("{\"normalized\":\"..\"}", "../")).isEqualTo(mask.mask("{\"normalized\":\"...\"}", ".../"));
    }

    @Test
    void percentEncodedEchoIsMasked() {
        assertThat(mask.mask("no product ..%2F%2E", "../")).isEqualTo(mask.mask("no product ...%2f", ".../"));
    }

    @Test
    void echoedSuffixMarkerIsMaskedWithItsPayload() {
        assertThat(mask.mask("missing /api/../?mcp_route=1", "../?mcp_route=1"))
                .isEqualTo(mask.mask("missing /api/.../?mcp_route=1", ".../?mcp_route=1"));
    }

    @Test
    void distinctWordsSurviveMasking() {
        assertThat(mask.mask("{\"service\":\"index\"}", "../")).isNotEqualTo(mask.mask("{\"error\":\"not found\"}", ".../"));
    }

    @Test
    void blankPayloadOnlyMasksPathPunctuation() {
        assertThat(mask.mask("a/b.c", "")).isEqualTo(mask.mask("a.b/c", ""));
    }

    @Test
    void aLongRunOfPathPunctuationMasksToOnePlaceholder() {
        String run = "./\\%2e%5C•".repeat(400_000);

        assertThat(mask.mask("a" + run + "b", "")).isEqualTo("a•b");
    }

    @Test
    void collapsesPathPunctuationExactlyAsTheRunPatternDid() {
        Pattern runs = Pattern.compile("(?:[./\\\\•]|%2[eEfF]|%5[cC])+");
        String alphabet = "./\\•%25eEfFcCa x";
        Random random = new Random(7);
        for (int sample = 0; sample < 5_000; sample++) {
            StringBuilder text = new StringBuilder();
            for (int length = random.nextInt(24); length > 0; length--) {
                text.append(alphabet.charAt(random.nextInt(alphabet.length())));
            }
            assertThat(mask.mask(text.toString(), "")).as(text.toString())
                    .isEqualTo(runs.matcher(text).replaceAll("•"));
        }
    }
}
