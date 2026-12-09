package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessItem;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.scan.ScanInventory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class MiningConsentTest {

    private final MiningUiFixture fixture = new MiningUiFixture();
    private final AccessTicks ticks = new AccessTicks();
    private final MiningConsent consent = new MiningConsent(fixture.mining, fixture.dialogs, ticks);

    @AfterEach
    void tearDown() {
        fixture.close();
    }

    @Test
    void namesTheTickedToolsMiningWillCallIncludingTickedWriteTools() {
        fixture.inventory.set(Optional.of(ScanInventory.toolsOnly(List.of(MiningUiFixture.LIST_DOCUMENTS,
                new McpToolDefinition("get_profile", "", "{\"type\":\"object\"}"),
                MiningUiFixture.ARCHIVE_DOCUMENT))));

        assertThat(consent.toolsToCall().names()).as("an unannotated tool named like a read starts ticked")
                .containsExactly("list_documents", "get_profile");
        assertThat(consent.toolsToCall().mayWrite()).isEmpty();

        optInArchive();
        assertThat(consent.toolsToCall().names()).containsExactly("list_documents", "get_profile", "archive_document");
        assertThat(consent.toolsToCall().mayWrite()).containsExactly("archive_document");
    }

    @Test
    void aTickedToolAnnotatedReadOnlyWithAWriteLikeNameIsNamedAndConsentedAsAWrite() {
        fixture.inventory.set(Optional.of(ScanInventory.toolsOnly(List.of(MiningUiFixture.LIST_DOCUMENTS,
                MiningUiFixture.ARCHIVE_LOGS))));
        tick(MiningUiFixture.ARCHIVE_LOGS);

        assertThat(consent.confirmMining(null)).isTrue();

        assertThat(fixture.dialogs.confirmedTools).extracting(ToolsToCall::mayWrite)
                .containsExactly(List.of("archive_logs"));
        assertThat(consent.takeConsentedWriteTools()).containsExactly("archive_logs");
    }

    @Test
    void collectingOnlyReadOnlyToolsStartsWithoutAsking() {
        assertThat(consent.confirmMining(null)).isTrue();

        assertThat(fixture.dialogs.asked).isEmpty();
    }

    @Test
    void aTickedWriteToolForcesTheConfirmation() {
        optInArchive();
        fixture.dialogs.confirmAnswers.add(false);

        assertThat(consent.confirmMining(null)).isFalse();

        assertThat(fixture.dialogs.asked).containsExactly("confirm-mining");
        assertThat(fixture.dialogs.confirmedTools).extracting(ToolsToCall::mayWrite)
                .containsExactly(List.of("archive_document"));
    }

    @Test
    void anUnannotatedToolWithAReadLikeNameIsCalledAsTheRunScreenTreatsItWithoutAsking() {
        fixture.inventory.set(Optional.of(ScanInventory.toolsOnly(List.of(
                new McpToolDefinition("get_profile", "", "{\"type\":\"object\"}")))));

        consent.confirmMining(null);

        assertThat(fixture.dialogs.asked).isEmpty();
    }

    @Test
    void aTickedUnannotatedToolWithANeutralNameCountsAsMayWrite() {
        McpToolDefinition profile = new McpToolDefinition("profile", "", "{\"type\":\"object\"}");
        fixture.inventory.set(Optional.of(ScanInventory.toolsOnly(List.of(profile))));
        tick(profile);

        consent.confirmMining(null);

        assertThat(fixture.dialogs.asked).containsExactly("confirm-mining");
    }

    @Test
    void asksForEveryRunThatMayWriteAndHandsTheWriteToolsToThatRunOnly() {
        optInArchive();
        assertThat(consent.confirmMining(null)).isTrue();
        assertThat(consent.takeConsentedWriteTools()).containsExactly("archive_document");
        assertThat(consent.takeConsentedWriteTools()).isEmpty();

        assertThat(consent.confirmMining(null)).isTrue();
        assertThat(fixture.dialogs.asked).containsExactly("confirm-mining", "confirm-mining");
    }

    @Test
    void consentFromAnEarlierConnectionCoversNothing() {
        optInArchive();
        consent.confirmMining(null);

        fixture.mining.reset();

        assertThat(consent.takeConsentedWriteTools()).isEmpty();
    }

    @Test
    void readOnlyCollectingIsNotConsentForALaterWriteTool() {
        consent.confirmMining(null);
        optInArchive();

        consent.confirmMining(null);

        assertThat(fixture.dialogs.asked).containsExactly("confirm-mining");
    }

    @Test
    void aRefusalIsNotRemembered() {
        optInArchive();
        fixture.dialogs.confirmAnswers.add(false);

        assertThat(consent.confirmMining(null)).isFalse();
        assertThat(consent.confirmMining(null)).isTrue();
        assertThat(fixture.dialogs.asked).containsExactly("confirm-mining", "confirm-mining");
    }

    @Test
    void theMineFirstPromptListsTheSameToolsAndMineCountsAsConsent() {
        optInArchive();
        fixture.dialogs.mineFirstAnswers.add(MineFirstChoice.MINE);

        assertThat(consent.mineFirst(null)).isEqualTo(MineFirstChoice.MINE);
        assertThat(consent.takeConsentedWriteTools()).containsExactly("archive_document");

        assertThat(fixture.dialogs.mineFirstTools).extracting(ToolsToCall::names)
                .containsExactly(List.of("list_documents", "get_document", "archive_document"));
        assertThat(fixture.dialogs.asked).containsExactly("mine-first");
    }

    @Test
    void theMineFirstPromptNamesEveryCallerAndThePassCount() {
        fixture.mining.preferences().setPasses(3);

        consent.mineFirst(null);

        assertThat(fixture.dialogs.mineFirstPlans).singleElement().satisfies(plan -> {
            assertThat(plan.callers()).containsExactly("alice", "bob", "No credential");
            assertThat(plan.passes()).isEqualTo(3);
        });
    }

    @Test
    void continuingWithoutMiningIsNotConsent() {
        optInArchive();
        fixture.dialogs.mineFirstAnswers.add(MineFirstChoice.CONTINUE_WITHOUT);

        consent.mineFirst(null);
        consent.confirmMining(null);

        assertThat(fixture.dialogs.asked).containsExactly("mine-first", "confirm-mining");
    }

    @Test
    void anUntickedReadOnlyToolIsNotCalled() {
        ticks.tick(AccessItem.tool(MiningUiFixture.GET_DOCUMENT), false);

        assertThat(consent.toolsToCall().names()).containsExactly("list_documents");
    }

    private void optInArchive() {
        tick(MiningUiFixture.ARCHIVE_DOCUMENT);
    }

    private void tick(McpToolDefinition tool) {
        ticks.tick(AccessItem.tool(tool), true);
    }
}
