package com.mcpscanner.ui.access;

import com.mcpscanner.access.mining.MiningCall;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.ui.widgets.dialog.FactList.Fact;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class CollectingTextTest {

    private static final List<String> CALLERS = List.of("User 1", "Peer", "No credential");

    @Test
    void saysWhyForBothCheckAccessAndScan() {
        assertThat(CollectingText.FIRST_TITLE).isEqualTo("Collect IDs first?");
        assertThat(CollectingText.FIRST_SENTENCE).isEqualTo("No IDs have been collected on this connection, so Check "
                + "access and Scan would send schema defaults in place of real IDs.");
    }

    @Test
    void readOnlyCollectingNamesTheToolsTheCallersAndThePasses() {
        CollectingPlan plan = new CollectingPlan(new ToolsToCall(List.of("list", "get"), Map.of()), CALLERS, 2);

        assertThat(CollectingText.facts(plan)).containsExactly(
                new Fact("Collecting calls", "2 read-only tools, resource reads, resources/list and prompts"),
                new Fact("As", "User 1, Peer and No credential"),
                new Fact("Passes", "2"));
    }

    @Test
    void saysHowManyOptedInToolsMayWrite() {
        CollectingPlan plan = new CollectingPlan(new ToolsToCall(List.of("list", "get", "archive"),
                Map.of("archive", "(no arguments)")), CALLERS, 3);

        assertThat(CollectingText.facts(plan)).first().isEqualTo(new Fact("Collecting calls",
                "3 tools (1 may write), resource reads, resources/list and prompts"));
    }

    @Test
    void aSingleReadOnlyToolAndNoToolsAreWordedPlainly() {
        assertThat(CollectingText.calls(new ToolsToCall(List.of("list"), Map.of())))
                .isEqualTo("1 read-only tool, resource reads, resources/list and prompts");
        assertThat(CollectingText.calls(new ToolsToCall(List.of(), Map.of())))
                .isEqualTo("No tools, only resource reads, resources/list and prompts");
    }

    @Test
    void aLoneCallerIsNamedAlone() {
        assertThat(NameList.joined(List.of("No credential"))).isEqualTo("No credential");
    }

    @Test
    void writeToolsAreAFactShowingExactlyTheArgumentsEachIsFirstSent() {
        McpToolDefinition updateEmail = new McpToolDefinition("update_email", "",
                "{\"type\":\"object\",\"properties\":{\"email\":{\"type\":\"string\"},\"username\":{\"type\":\"string\"}},"
                        + "\"required\":[\"email\"]}");
        McpToolDefinition archive = new McpToolDefinition("archive", "", "{\"type\":\"object\",\"properties\":{}}");
        CollectingPlan plan = new CollectingPlan(ToolsToCall.of(List.of(updateEmail, archive)), CALLERS, 2);

        assertThat(CollectingText.facts(plan)).last().satisfies(fact -> {
            assertThat(fact.label()).isEqualTo("Write tools");
            assertThat(fact.value()).contains("update_email: email=" + MiningCall.ToolCall.first(updateEmail)
                            .params().path("arguments").path("email").asText() + "\n")
                    .contains("archive: (no arguments)")
                    .contains("called once as every user with exactly the arguments shown")
                    .doesNotContain("username");
        });
    }

    @Test
    void aReadOnlyPlanHasNoWriteToolsFact() {
        CollectingPlan plan = new CollectingPlan(new ToolsToCall(List.of("list"), Map.of()), CALLERS, 1);

        assertThat(CollectingText.facts(plan)).extracting(Fact::label).doesNotContain("Write tools");
    }
}
