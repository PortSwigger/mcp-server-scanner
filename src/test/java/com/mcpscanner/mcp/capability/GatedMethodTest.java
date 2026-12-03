package com.mcpscanner.mcp.capability;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.mcp.McpObjectMapper;
import org.junit.jupiter.api.Test;

import java.util.Map;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class GatedMethodTest {

    @Test
    void completionNeedsACompletionValuesArray() {
        assertThat(GatedMethod.COMPLETION.answeredBy(result("{\"completion\":{\"values\":[]}}"))).isTrue();
        assertThat(GatedMethod.COMPLETION.answeredBy(result("{\"completion\":{\"values\":\"a\"}}"))).isFalse();
        assertThat(GatedMethod.COMPLETION.answeredBy(result("{}"))).isFalse();
        assertThat(GatedMethod.COMPLETION.answeredBy(Optional.empty())).isFalse();
    }

    @Test
    void listingsNeedTheirOwnArray() {
        assertThat(GatedMethod.TOOLS_LIST.answeredBy(result("{\"tools\":[]}"))).isTrue();
        assertThat(GatedMethod.RESOURCE_TEMPLATES_LIST.answeredBy(result("{\"resources\":[]}"))).isFalse();
    }

    @Test
    void emptyResultMethodsAcceptAnyResultObject() {
        assertThat(GatedMethod.LOGGING.answeredBy(result("{}"))).isTrue();
        assertThat(GatedMethod.LOGGING.shape().distinctive()).isFalse();
        assertThat(GatedMethod.COMPLETION.shape().distinctive()).isTrue();
    }

    @Test
    void onlyTheSubscriptionIsUndone() {
        assertThat(GatedMethod.RESOURCE_SUBSCRIPTION.undoneBy()).contains("resources/unsubscribe");
        assertThat(GatedMethod.LOGGING.undoneBy()).isEmpty();
    }

    @Test
    void advertisedCapabilitiesFollowTheSpecificationKeys() {
        AdvertisedCapabilities advertised = AdvertisedCapabilities.of(
                Map.of("tools", Map.of(), "resources", Map.of("subscribe", false)), "2025-11-25");

        assertThat(advertised.unadvertised()).containsExactly(GatedMethod.PROMPTS_LIST, GatedMethod.COMPLETION,
                GatedMethod.LOGGING, GatedMethod.RESOURCE_SUBSCRIPTION);
    }

    @Test
    void probeParamsAreWellFormedOrAbsent() {
        ProbeInputs none = new ProbeInputs(Optional.empty(), Optional.empty());
        ProbeInputs some = new ProbeInputs(CompletionReference.forTemplate("file:///{name}"),
                Optional.of("file:///a.txt"));

        assertThat(GatedMethod.COMPLETION.params(none)).isEmpty();
        assertThat(GatedMethod.RESOURCE_SUBSCRIPTION.params(none)).isEmpty();
        assertThat(GatedMethod.COMPLETION.params(some)).contains(
                "{\"ref\":{\"type\":\"ref/resource\",\"uri\":\"file:///{name}\"},"
                        + "\"argument\":{\"name\":\"name\",\"value\":\"a\"}}");
        assertThat(GatedMethod.RESOURCE_SUBSCRIPTION.params(some)).contains("{\"uri\":\"file:///a.txt\"}");
        assertThat(GatedMethod.LOGGING.params(none)).contains("{\"level\":\"debug\"}");
    }

    @Test
    void anUnknownMethodAnsweredWithAResultAdmitsOnlyDistinctShapedAnswers() {
        JsonNode catchAll = result("{}").orElseThrow();
        UnknownMethodControl answering = UnknownMethodControl.answered(catchAll);

        assertThat(answering.admits(GatedMethod.LOGGING, catchAll)).isFalse();
        assertThat(answering.admits(GatedMethod.TOOLS_LIST, result("{\"tools\":[]}").orElseThrow())).isTrue();
        assertThat(UnknownMethodControl.answered(result("{\"tools\":[]}").orElseThrow())
                .admits(GatedMethod.TOOLS_LIST, result("{\"tools\":[]}").orElseThrow())).isFalse();
    }

    @Test
    void onlyAnExplicitRefusalAdmitsAnEmptyResult() {
        JsonNode empty = result("{}").orElseThrow();

        assertThat(UnknownMethodControl.refused().admits(GatedMethod.LOGGING, empty)).isTrue();
        assertThat(UnknownMethodControl.unanswered().admits(GatedMethod.LOGGING, empty)).isFalse();
        assertThat(UnknownMethodControl.unanswered()
                .admits(GatedMethod.COMPLETION, result("{\"completion\":{\"values\":[]}}").orElseThrow())).isTrue();
    }

    @Test
    void completionsIsNotProbedUnderTheFirstProtocolVersion() {
        AdvertisedCapabilities old = AdvertisedCapabilities.of(Map.of(), "2024-11-05");

        assertThat(old.unadvertised()).doesNotContain(GatedMethod.COMPLETION).contains(GatedMethod.LOGGING);
        assertThat(old.undefined()).containsExactly(GatedMethod.COMPLETION);
        assertThat(AdvertisedCapabilities.of(Map.of(), "2025-03-26").unadvertised()).contains(GatedMethod.COMPLETION);
    }

    static Optional<JsonNode> result(String json) {
        try {
            return Optional.of(McpObjectMapper.INSTANCE.readTree(json));
        } catch (Exception invalid) {
            throw new IllegalArgumentException(invalid);
        }
    }
}
