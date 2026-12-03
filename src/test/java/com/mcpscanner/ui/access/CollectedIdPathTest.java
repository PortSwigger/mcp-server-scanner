package com.mcpscanner.ui.access;

import com.mcpscanner.identity.EnteredValue;
import com.mcpscanner.identity.MinedPass;
import com.mcpscanner.identity.MinedSource;
import com.mcpscanner.identity.MinedValue;
import com.mcpscanner.identity.SentValue;
import com.mcpscanner.identity.ValueScope;
import org.junit.jupiter.api.Test;

import java.util.List;
import java.util.Optional;

import static org.assertj.core.api.Assertions.assertThat;

class CollectedIdPathTest {

    private static final MinedValue SITE = mined("siteId", "3753", "tools/call ListWixSites", "sites[0].id",
            firstPass());
    private static final MinedValue SOURCE = mined("source", "domain_widget_check", "tools/call GetSuggestedDomains",
            "structuredContent.source", fedPass(2, "siteId", "3753"));

    @Test
    void anEnteredValueWasEnteredByHand() {
        assertThat(CollectedIdPath.describe("User 1", new EnteredValue("siteId", "1"), List.of()))
                .isEqualTo("Entered by hand.");
    }

    @Test
    void aFirstPassIdNamesTheCallTheUserAndTheReplyField() {
        assertThat(CollectedIdPath.describe("User 1", SITE, List.of(SITE)))
                .isEqualTo("Pass 1 as User 1: tools/call ListWixSites → siteId 3753 at sites[0].id (this ID)");
    }

    @Test
    void aLaterPassIdFollowsTheIdItWasSentBackToWhereThatWasFound() {
        assertThat(CollectedIdPath.describe("User 1", SOURCE, List.of(SITE, SOURCE)))
                .isEqualTo("Pass 1 as User 1: tools/call ListWixSites → siteId 3753 at sites[0].id → Pass 2: "
                        + "tools/call GetSuggestedDomains, sent that siteId → source domain_widget_check at "
                        + "structuredContent.source (this ID)");
    }

    @Test
    void anIdSentThatIsNoLongerCollectedIsNamedInPlace() {
        assertThat(CollectedIdPath.describe("User 1", SOURCE, List.of(SOURCE)))
                .isEqualTo("Pass 2 as User 1: tools/call GetSuggestedDomains, sent siteId 3753 → source "
                        + "domain_widget_check at structuredContent.source (this ID)");
    }

    @Test
    void anIdCollectedBeforePassesWereRecordedNamesOnlyTheCallAndField() {
        MinedValue old = new MinedValue("siteId", "3753", new MinedSource("tools/call ListWixSites", "sites[0].id"),
                ValueScope.PRIVATE);

        assertThat(CollectedIdPath.describe("User 1", old, List.of(old)))
                .isEqualTo("As User 1: tools/call ListWixSites → siteId 3753 at sites[0].id (this ID)");
    }

    @Test
    void idsThatWereSentToEachOtherStopTheChainInsteadOfLooping() {
        MinedValue first = mined("a", "1", "tools/call A", "a", fedPass(2, "b", "2"));
        MinedValue second = mined("b", "2", "tools/call B", "b", fedPass(3, "a", "1"));

        assertThat(CollectedIdPath.describe("User 1", second, List.of(first, second)))
                .isEqualTo("Pass 2 as User 1: tools/call A, sent b 2 → a 1 at a → Pass 3: tools/call B, sent that a "
                        + "→ b 2 at b (this ID)");
    }

    private static MinedValue mined(String argument, String value, String operation, String field,
                                     MinedPass pass) {
        return new MinedValue(argument, value, new MinedSource(operation, field, Optional.of(pass)),
                ValueScope.PRIVATE);
    }

    private static MinedPass firstPass() {
        return new MinedPass(1, Optional.empty());
    }

    private static MinedPass fedPass(int number, String argument, String value) {
        return new MinedPass(number, Optional.of(new SentValue(argument, value)));
    }
}
