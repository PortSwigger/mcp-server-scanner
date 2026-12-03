package com.mcpscanner.checks.api.crossidentity;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.mcp.McpObjectMapper;
import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.stream.Collectors;
import java.util.stream.IntStream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class ResultComparisonTest {

    @Test
    void identicalResultsAreTheSameWithoutLearningAnything() {
        AtomicInteger learned = new AtomicInteger();
        ChangingFields lazy = ChangingFields.learnedOnDemand(() -> {
            learned.incrementAndGet();
            return ChangingFields.NONE;
        });

        assertThat(ResultComparison.of(note("a1", "t1"), note("a1", "t1"), lazy)).isEqualTo(ResultMatch.SAME);
        assertThat(learned).hasValue(0);
    }

    @Test
    void aFieldThatChangesBetweenTheOwnersTwoCallsIsLeftOut() {
        ChangingFields changing = ChangingFields.between(note("a1", "t1"), note("a1", "t2"));

        assertThat(ResultComparison.of(note("a1", "t1"), note("a1", "t9"), changing))
                .isEqualTo(ResultMatch.SAME_IGNORING_CHANGING_FIELDS);
    }

    @Test
    void aStableFieldThatDiffersIsStillADifference() {
        ChangingFields changing = ChangingFields.between(note("a1", "t1"), note("a1", "t2"));

        assertThat(ResultComparison.of(note("a1", "t1"), note("b7", "t9"), changing)).isEqualTo(ResultMatch.DIFFERENT);
    }

    @Test
    void withoutChangingFieldsADifferenceInAnyFieldIsADifference() {
        assertThat(ResultComparison.of(note("a1", "t1"), note("a1", "t9"), ChangingFields.NONE))
                .isEqualTo(ResultMatch.DIFFERENT);
    }

    @Test
    void plainTextThatChangesOnItsOwnLeavesNothingToCompareSoOnlyExactMatchesCount() {
        ChangingFields changing = ChangingFields.between(text("session_key=sess-1"), text("session_key=sess-2"));

        assertThat(changing.ignoresAny()).isFalse();
        assertThat(ResultComparison.of(text("session_key=sess-1"), text("session_key=sess-7"), changing))
                .isEqualTo(ResultMatch.DIFFERENT);
    }

    @Test
    void structuredContentIsComparedValueByValue() {
        JsonNode first = json("{\"structuredContent\":{\"id\":\"a1\",\"at\":1},\"content\":[]}");
        JsonNode second = json("{\"structuredContent\":{\"id\":\"a1\",\"at\":2},\"content\":[]}");
        JsonNode peer = json("{\"structuredContent\":{\"id\":\"a1\",\"at\":3},\"content\":[]}");

        assertThat(ResultComparison.of(first, peer, ChangingFields.between(first, second)))
                .isEqualTo(ResultMatch.SAME_IGNORING_CHANGING_FIELDS);
    }

    @Test
    void nearlyAllValuesMatchingIsSimilar() {
        JsonNode owner = record(20, "owner-view");
        JsonNode peer = record(20, "peer-view");

        assertThat(ResultComparison.of(owner, peer, ChangingFields.NONE)).isEqualTo(ResultMatch.SIMILAR);
    }

    @Test
    void aMinorityOfMatchingValuesIsDifferent() {
        JsonNode owner = json(embedded("{\"id\":\"a1\",\"title\":\"Alice plan\",\"kind\":\"note\"}"));
        JsonNode peer = json(embedded("{\"id\":\"b2\",\"title\":\"Bob plan\",\"kind\":\"note\"}"));

        assertThat(ResultComparison.of(owner, peer, ChangingFields.NONE)).isEqualTo(ResultMatch.DIFFERENT);
    }

    @Test
    void anExtraOrMissingValueCountsAgainstSimilarity() {
        JsonNode owner = record(20, "same");
        JsonNode trimmed = json(embedded("{\"id\":\"a1\"}"));

        assertThat(ResultComparison.of(owner, trimmed, ChangingFields.NONE)).isEqualTo(ResultMatch.DIFFERENT);
    }

    @Test
    void changingFieldsAreLearnedOnlyOnceWhenAsked() {
        AtomicInteger learned = new AtomicInteger();
        ChangingFields lazy = ChangingFields.learnedOnDemand(() -> {
            learned.incrementAndGet();
            return ChangingFields.between(note("a1", "t1"), note("a1", "t2"));
        });

        ResultComparison.of(note("a1", "t1"), note("a1", "t3"), lazy);
        ResultComparison.of(note("a1", "t1"), note("a1", "t4"), lazy);

        assertThat(learned).hasValue(1);
    }

    @Test
    void aResultTooLargeToCompareValueByValueIsOnlyTheSameWhenIdentical() {
        JsonNode owner = json(nestedWide("owner"));
        JsonNode peer = json(nestedWide("peer"));

        assertThat(ResultComparison.tolerant(owner)).isFalse();
        assertThat(ResultComparison.tolerant(note("a1", "t1"))).isTrue();
        assertThat(ResultComparison.of(owner, json(nestedWide("owner")), ChangingFields.NONE)).isEqualTo(ResultMatch.SAME);
        assertThat(ResultComparison.of(owner, peer, ChangingFields.between(owner, peer))).isEqualTo(ResultMatch.DIFFERENT);
        assertThat(ChangingFields.between(owner, peer).ignoresAny()).isFalse();
        assertThat(ResultComparison.matchingShare(owner, peer, ChangingFields.NONE)).isZero();
    }

    @Test
    void aSmallResultBesideOneTooLargeIsDifferentWithoutLearning() {
        AtomicInteger learned = new AtomicInteger();
        ChangingFields lazy = ChangingFields.learnedOnDemand(() -> {
            learned.incrementAndGet();
            return ChangingFields.NONE;
        });

        assertThat(ResultComparison.of(note("a1", "t1"), json(nestedWide("peer")), lazy))
                .isEqualTo(ResultMatch.DIFFERENT);
        assertThat(learned).hasValue(0);
    }

    @Test
    void comparingTwoMegabyteResultsStaysQuick() {
        String owner = nestedWide("owner", 30, 40_000);
        String peer = nestedWide("peer", 30, 40_000);

        assertThat(owner.length()).isGreaterThan(6_000_000);
        assertTimeoutPreemptively(Duration.ofSeconds(5), () -> {
            JsonNode ownerResult = json(owner);
            JsonNode peerResult = json(peer);
            ResultComparison.of(ownerResult, peerResult, ChangingFields.between(ownerResult, peerResult));
            ResultComparison.matchingShare(ownerResult, peerResult, ChangingFields.NONE);
        });
    }

    private static String nestedWide(String marker) {
        return nestedWide(marker, 30, 4_000);
    }

    private static String nestedWide(String marker, int depth, int width) {
        String siblings = IntStream.range(0, width).mapToObj(String::valueOf).collect(Collectors.joining(","));
        String nested = "\"" + marker + "\"";
        for (int level = 0; level < depth; level++) {
            nested = "{\"level\":[" + nested + "," + siblings + "]}";
        }
        return "{\"structuredContent\":" + nested + ",\"content\":[]}";
    }

    private static JsonNode note(String id, String fetchedAt) {
        return json(embedded("{\"id\":\"" + id + "\",\"title\":\"Plan\",\"body\":\"Ship it\",\"fetched_at\":\""
                + fetchedAt + "\"}"));
    }

    private static JsonNode record(int fields, String last) {
        String values = IntStream.range(0, fields - 1).mapToObj(index -> "\"f" + index + "\":\"v" + index + "\"")
                .collect(Collectors.joining(","));
        return json(embedded("{" + values + ",\"view\":\"" + last + "\"}"));
    }

    private static JsonNode text(String text) {
        return json("{\"content\":[{\"type\":\"text\",\"text\":\"" + text + "\"}]}");
    }

    private static String embedded(String data) {
        return "{\"content\":[{\"type\":\"text\",\"text\":" + McpObjectMapper.INSTANCE.valueToTree(data) + "}]}";
    }

    private static JsonNode json(String text) {
        try {
            return McpObjectMapper.INSTANCE.readTree(text);
        } catch (Exception invalid) {
            throw new IllegalArgumentException(invalid);
        }
    }
}
