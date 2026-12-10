package com.mcpscanner.ui;

import com.fasterxml.jackson.databind.node.TextNode;
import com.mcpscanner.access.mining.MiningCall;
import com.mcpscanner.access.mining.WriteBatch;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.mcp.ToolAnnotations;
import com.mcpscanner.scan.MinedArguments;
import com.mcpscanner.scan.ToolCallEstimate;
import com.mcpscanner.ui.widgets.dialog.ShellProbe;
import org.junit.jupiter.api.Test;

import javax.swing.JCheckBox;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static com.mcpscanner.ui.widgets.dialog.ShellProbe.onEdt;
import static org.assertj.core.api.Assertions.assertThat;

class DestructiveScanConfirmationTest {

    private static final McpToolDefinition DELETE_NOTE = new McpToolDefinition("delete_note", "",
            "{\"type\":\"object\",\"properties\":{\"note_id\":{\"type\":\"string\",\"default\":\"n-1\"}}}",
            List.of(), new ToolAnnotations(null, false, true, null, null));
    private static final McpToolDefinition DELETE_PROJECT = new McpToolDefinition("delete_project", "", "{}");
    private static final List<McpToolDefinition> WRITES = List.of(DELETE_NOTE, DELETE_PROJECT);

    @Test
    void checkAccessAsksToReplayWithTheToolsTheWarningAndTheDontAskAgainChoice() throws Exception {
        ShellProbe<DestructiveScanConfirmation.Result> probe = replay();

        assertThat(probe.title()).isEqualTo("Replay write tools as other users?");
        assertThat(probe.text()).containsSubsequence("Check access will repeat the owner's calls to 2 write tools "
                + "as every compared user", DestructiveScanConfirmation.ADVISORY, "Don't ask again for this server");
        assertThat(probe.tableRows()).containsExactly(List.of("Tool", "Server says"),
                List.of("delete_note", "Destructive"), List.of("delete_project", "Not marked read-only"));
        assertThat(probe.warnings()).containsExactly(DestructiveScanConfirmation.REPLAY_WARNING);
        assertThat(probe.buttons()).containsExactly("Cancel", "Replay 2 write tools");
    }

    @Test
    void enterCancelsAndOnlyTheProceedButtonApproves() throws Exception {
        ShellProbe<DestructiveScanConfirmation.Result> probe = replay();

        assertThat(probe.enterButton()).isEqualTo("Cancel");
        assertThat(probe.click("Cancel")).isEqualTo(new DestructiveScanConfirmation.Result(false, false));
        assertThat(probe.click("Replay 2 write tools")).isEqualTo(new DestructiveScanConfirmation.Result(true, false));
    }

    @Test
    void dontAskAgainIsRememberedOnlyWithAnApproval() throws Exception {
        ShellProbe<DestructiveScanConfirmation.Result> probe = replay();
        onEdt(() -> {
            probe.find(JCheckBox.class).setSelected(true);
            return null;
        });

        assertThat(probe.click("Replay 2 write tools")).isEqualTo(new DestructiveScanConfirmation.Result(true, true));
        assertThat(probe.click("Cancel")).isEqualTo(new DestructiveScanConfirmation.Result(false, false));
    }

    @Test
    void scanNamesWhatCallsTheToolsAndCountsThemOnItsButton() throws Exception {
        ShellProbe<DestructiveScanConfirmation.Result> probe = ShellProbe.of(() -> DestructiveScanConfirmation.shell(
                ScanWriteWording.lines(WRITES, "The extension's checks")));

        assertThat(probe.title()).isEqualTo("Scan write tools?");
        assertThat(probe.text()).contains("The extension's checks will call 2 write tools with "
                + "attacker-controlled inputs.");
        assertThat(probe.warnings()).containsExactly(DestructiveScanConfirmation.CALL_WARNING);
        assertThat(probe.buttons()).containsExactly("Cancel", "Scan with 2 write tools");
    }

    @Test
    void scanSaysAboutHowManyTimesItWillCallEachWriteTool() throws Exception {
        ShellProbe<DestructiveScanConfirmation.Result> probe = ShellProbe.of(() -> DestructiveScanConfirmation.shell(
                ScanWriteWording.lines(WRITES, "The extension's checks",
                        new ToolCallEstimate(Map.of("delete_note", 1358)))));

        assertThat(probe.text()).contains("The extension's checks will call 2 write tools with "
                + "attacker-controlled inputs, each about as many times as shown.");
        assertThat(probe.tableRows()).containsExactly(List.of("Tool", "Server says", "Calls"),
                List.of("delete_note", "Destructive", "about 1,358"),
                List.of("delete_project", "Not marked read-only", "Unknown"));
    }

    @Test
    void collectedValuesAlsoSayHowManyTimesEachWriteToolIsCalled() throws Exception {
        ShellProbe<DestructiveScanConfirmation.Result> probe = ShellProbe.of(() -> DestructiveScanConfirmation.shell(
                new ScanWriteWording(() -> "The extension's checks").minedLines(List.of(DELETE_NOTE),
                        new MinedArguments(Map.of("delete_note", Set.of("note_id"))),
                        new ToolCallEstimate(Map.of("delete_note", 358)))));

        assertThat(probe.tableRows()).containsExactly(List.of("Tool", "Server says", "Arguments", "Calls"),
                List.of("delete_note", "Destructive", "note_id=n-1 (collected)", "about 358"));
    }

    @Test
    void collectedValuesShowEveryArgumentSentAndOfferNoDontAskAgain() throws Exception {
        ShellProbe<DestructiveScanConfirmation.Result> probe = ShellProbe.of(() -> DestructiveScanConfirmation.shell(
                new ScanWriteWording(() -> "The extension's checks").minedLines(List.of(DELETE_NOTE),
                        new MinedArguments(Map.of("delete_note", Set.of("note_id"))), ToolCallEstimate.NONE)));

        assertThat(probe.tableRows()).containsExactly(List.of("Tool", "Server says", "Arguments"),
                List.of("delete_note", "Destructive", "note_id=n-1 (collected)"));
        assertThat(probe.findAll(JCheckBox.class)).isEmpty();
        assertThat(probe.click("Scan with 1 write tool")).isEqualTo(new DestructiveScanConfirmation.Result(true,
                false));
    }

    @Test
    void collectingShowsEachCallAsTheUserSendingItAndRefusesOnEnter() throws Exception {
        WriteBatch batch = new WriteBatch(List.of(
                new WriteBatch.UserWrites("alice", List.of(new MiningCall.ToolCall(DELETE_NOTE,
                        Map.of("note_id", TextNode.valueOf("n-1007"))))),
                new WriteBatch.UserWrites("<html>bob", List.of(new MiningCall.ToolCall(DELETE_PROJECT, Map.of())))));
        ShellProbe<DestructiveScanConfirmation.Result> probe = ShellProbe.of(() ->
                DestructiveScanConfirmation.shell(MiningWriteLines.of(batch)));

        assertThat(probe.title()).isEqualTo("Send these write calls while collecting?");
        assertThat(probe.tableRows()).containsExactly(List.of("As", "Tool", "Arguments"),
                List.of("alice", "delete_note", "note_id=n-1007"),
                List.of("<html>bob", "delete_project", "(no arguments)"));
        assertThat(probe.warnings()).containsExactly(DestructiveScanConfirmation.COLLECTING_WARNING);
        assertThat(probe.text()).contains(DestructiveScanConfirmation.COLLECTING_NOTE);
        assertThat(probe.buttons()).containsExactly("Refuse write calls", "Send 2 write calls");
        assertThat(probe.enterButton()).isEqualTo("Refuse write calls");
        assertThat(probe.rendersHtmlLiterally()).isTrue();
        assertThat(probe.click("Refuse write calls")).isEqualTo(new DestructiveScanConfirmation.Result(false, false));
    }

    private static ShellProbe<DestructiveScanConfirmation.Result> replay() throws Exception {
        return ShellProbe.of(() -> DestructiveScanConfirmation.shell(CheckAccessWriteWording.lines(WRITES)));
    }
}
