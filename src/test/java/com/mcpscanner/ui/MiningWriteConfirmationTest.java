package com.mcpscanner.ui;

import com.fasterxml.jackson.databind.node.TextNode;
import com.mcpscanner.access.mining.MiningCall;
import com.mcpscanner.access.mining.WriteBatch;
import com.mcpscanner.config.ExtensionConfigStore;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.testutil.InMemoryPersistedObject;
import org.junit.jupiter.api.Test;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class MiningWriteConfirmationTest {

    private static final String ENDPOINT = "https://mcp.test/mcp";
    private static final McpToolDefinition ARCHIVE = new McpToolDefinition("campaigns_archive", "", "{}");
    private static final McpToolDefinition ARCHIVE_WITH_NOTE = new McpToolDefinition("campaigns_archive", "",
            "{\"type\":\"object\",\"properties\":{\"id\":{\"type\":\"string\"},"
                    + "\"note\":{\"type\":\"string\",\"default\":\"archived by test\"}},\"required\":[\"id\"]}");

    private final ExtensionConfigStore config = InMemoryPersistedObject.configStore();
    private final List<DestructiveScanConfirmation.Lines> shown = new ArrayList<>();

    @Test
    void listsEveryWriteCallWithEveryArgumentItWillSendAndTheUserSendingIt() {
        approval(new DestructiveScanConfirmation.Result(true, false)).approve(new WriteBatch(List.of(
                new WriteBatch.UserWrites("alice", List.of(new MiningCall.ToolCall(ARCHIVE_WITH_NOTE,
                        Map.of("id", TextNode.valueOf("c0a11ce0-0001"))))),
                new WriteBatch.UserWrites("bob", List.of(new MiningCall.ToolCall(ARCHIVE, Map.of()))))));

        assertThat(shown).singleElement().satisfies(lines -> {
            assertThat(lines.sentence()).isEqualTo("Collecting will send 2 write calls to 1 tool, exactly as shown.");
            assertThat(lines.purpose().title()).isEqualTo("Send these write calls while collecting?");
            assertThat(lines.purpose().refuseLabel()).isEqualTo("Refuse write calls");
            assertThat(lines.purpose().proceedLabel(lines.rows().size())).isEqualTo("Send 2 write calls");
            assertThat(lines.columns()).containsExactly("As", "Tool", "Arguments");
            assertThat(lines.rows()).containsExactly(
                    List.of("alice", "campaigns_archive", "id=c0a11ce0-0001, note=archived by test"),
                    List.of("bob", "campaigns_archive", "(no arguments)"));
        });
    }

    @Test
    void cancellingRefusesTheCalls() {
        assertThat(approval(new DestructiveScanConfirmation.Result(false, false))
                .approve(WriteBatch.of("alice", List.of(new MiningCall.ToolCall(ARCHIVE, Map.of()))))).isFalse();
    }

    @Test
    void alwaysShowsTheIdsEvenWhenScanWasToldNotToAskAgainForTheServer() {
        config.setDontAskAgain(ENDPOINT, true);

        boolean approved = approval(new DestructiveScanConfirmation.Result(false, false))
                .approve(WriteBatch.of("alice", List.of(new MiningCall.ToolCall(ARCHIVE, Map.of()))));

        assertThat(approved).isFalse();
        assertThat(shown).hasSize(1);
    }

    @Test
    void offersNoDontAskAgainAndNeverRecordsOne() {
        approval(new DestructiveScanConfirmation.Result(true, true))
                .approve(WriteBatch.of("alice", List.of(new MiningCall.ToolCall(ARCHIVE, Map.of()))));
        approval(new DestructiveScanConfirmation.Result(true, false))
                .approve(WriteBatch.of("alice", List.of(new MiningCall.ToolCall(ARCHIVE, Map.of()))));

        assertThat(shown).hasSize(2).allSatisfy(lines -> assertThat(lines.offerDontAskAgain()).isFalse());
        assertThat(config.dontAskAgain(ENDPOINT)).isFalse();
    }

    private MiningWriteConfirmation approval(DestructiveScanConfirmation.Result answer) {
        return new MiningWriteConfirmation((parent, lines) -> {
            shown.add(lines);
            return answer;
        }, null);
    }
}
