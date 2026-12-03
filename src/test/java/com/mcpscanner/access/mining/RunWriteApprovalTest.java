package com.mcpscanner.access.mining;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.node.TextNode;
import com.mcpscanner.mcp.McpToolDefinition;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.mcpscanner.access.mining.ScriptedServer.stringArgument;
import static com.mcpscanner.access.mining.ScriptedServer.unannotatedTool;
import static org.assertj.core.api.Assertions.assertThat;

class RunWriteApprovalTest {

    private static final McpToolDefinition ARCHIVE = unannotatedTool("archive_document", stringArgument("doc_id"));

    private final List<WriteBatch> shown = new ArrayList<>();
    private boolean answer = true;

    @Test
    void asksAgainOnlyForCallsNotShownYet() {
        RunWriteApproval approval = approval(Set.of());

        assertThat(approval.approve(batch("alice", call(Map.of())))).isTrue();
        assertThat(approval.approve(batch("alice", call(Map.of("doc_id", "d-1")), call(Map.of())))).isTrue();
        assertThat(approval.approve(batch("alice", call(Map.of("doc_id", "d-1"))))).isTrue();
        assertThat(approval.approve(batch("bob", call(Map.of("doc_id", "d-1"))))).isTrue();

        assertThat(shown).extracting(WriteBatch::toString).hasSize(3);
        assertThat(shown.get(1).calls()).extracting(call -> call.arguments().toString())
                .containsExactly("{doc_id=\"d-1\"}");
    }

    @Test
    void argumentFreeCallsToToolsConsentedUpFrontNeedNoSecondPrompt() {
        RunWriteApproval approval = approval(Set.of("archive_document"));

        assertThat(approval.approve(batch("alice", call(Map.of())))).isTrue();
        assertThat(shown).isEmpty();

        assertThat(approval.approve(batch("alice", call(Map.of("doc_id", "d-1"))))).isTrue();
        assertThat(shown).singleElement().extracting(WriteBatch::calls).asList().hasSize(1);
    }

    @Test
    void aToolNotConsentedUpFrontIsStillShownEvenWithoutArguments() {
        RunWriteApproval approval = approval(Set.of("some_other_tool"));

        approval.approve(batch("alice", call(Map.of())));

        assertThat(shown).hasSize(1);
    }

    @Test
    void aRefusalStandsForTheRestOfTheRun() {
        answer = false;
        RunWriteApproval approval = approval(Set.of());

        assertThat(approval.approve(batch("alice", call(Map.of())))).isFalse();
        assertThat(approval.approve(batch("alice", call(Map.of("doc_id", "d-1"))))).isFalse();

        assertThat(shown).hasSize(1);
    }

    @Test
    void refusingNewIdsRefusesThatBatchAndEveryLaterOne() {
        RunWriteApproval approval = approval(Set.of("archive_document"));
        answer = false;

        assertThat(approval.approve(batch("alice", call(Map.of("doc_id", "d-1"))))).isFalse();
        assertThat(approval.approve(batch("alice", call(Map.of())))).isFalse();
    }

    private RunWriteApproval approval(Set<String> consented) {
        return new RunWriteApproval(batch -> {
            shown.add(batch);
            return answer;
        }, consented);
    }

    private static WriteBatch batch(String user, MiningCall.ToolCall... calls) {
        return WriteBatch.of(user, List.of(calls));
    }

    private static MiningCall.ToolCall call(Map<String, String> arguments) {
        Map<String, JsonNode> values = new HashMap<>();
        arguments.forEach((name, value) -> values.put(name, TextNode.valueOf(value)));
        return new MiningCall.ToolCall(ARCHIVE, values);
    }
}
