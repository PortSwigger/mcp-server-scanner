package com.mcpscanner.ui.access;

import com.mcpscanner.identity.EnteredValue;
import com.mcpscanner.testutil.MontoyaTestFactory;
import com.mcpscanner.ui.widgets.dialog.ChoiceList;
import com.mcpscanner.ui.widgets.dialog.ShellProbe;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.swing.JTextField;
import java.util.List;
import java.util.Map;
import java.util.Optional;

import static com.mcpscanner.ui.widgets.dialog.ShellProbe.onEdt;
import static org.assertj.core.api.Assertions.assertThat;

class CollectingDialogsTest {

    private static final CollectingPlan WRITING_PLAN = new CollectingPlan(new ToolsToCall(List.of("list", "archive"),
            Map.of("archive", "(no arguments)")), List.of("alice", "bob", "No credential"), 2);

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
    }

    @Test
    void collectFirstAsksWithTheFactsAndAnswersEachChoice() throws Exception {
        ShellProbe<MineFirstChoice> probe = ShellProbe.of(() -> CollectFirstDialog.shell(WRITING_PLAN));

        assertThat(probe.title()).isEqualTo("Collect IDs first?");
        assertThat(probe.text()).containsSubsequence(CollectingText.FIRST_SENTENCE, "Collecting calls",
                "2 tools (1 may write), resource reads, resources/list and prompts", "As",
                "alice, bob and No credential", "Passes", "2", "Write tools", "archive: (no arguments)");
        assertThat(probe.warnings()).containsExactly(CollectingText.WARNING);
        assertThat(probe.buttons()).containsExactly("Cancel", "Continue without IDs", "Collect IDs");
        assertThat(probe.enterButton()).isEqualTo("Collect IDs");
        assertThat(probe.click("Collect IDs")).isEqualTo(MineFirstChoice.MINE);
        assertThat(probe.click("Continue without IDs")).isEqualTo(MineFirstChoice.CONTINUE_WITHOUT);
        assertThat(probe.click("Cancel")).isEqualTo(MineFirstChoice.CANCEL);
    }

    @Test
    void collectIdsShowsWhatCollectingCallsAndEnterCancels() throws Exception {
        ShellProbe<Boolean> probe = ShellProbe.of(() -> CollectIdsDialog.shell(WRITING_PLAN));

        assertThat(probe.title()).isEqualTo("Collect IDs?");
        assertThat(probe.text()).containsSubsequence(CollectingText.CONFIRM_SENTENCE, "Collecting calls", "As",
                "Passes", "Write tools", "exactly the arguments shown");
        assertThat(probe.warnings()).containsExactly(CollectingText.WARNING);
        assertThat(probe.buttons()).containsExactly("Cancel", "Collect IDs");
        assertThat(probe.enterButton()).isEqualTo("Cancel");
        assertThat(probe.click("Collect IDs")).isTrue();
        assertThat(probe.click("Cancel")).isFalse();
    }

    @Test
    void clearIdsOffersThisUserOrAllUsersWithCountsAndOneDestructiveButton() throws Exception {
        ShellProbe<ClearChoice> probe = ShellProbe.of(() -> ClearIdsDialog.shell(new ClearCounts("User 1", 7, 14)));

        assertThat(probe.title()).isEqualTo("Clear collected IDs?");
        assertThat(probe.text()).containsSubsequence(ClearIdsDialog.SENTENCE, "User 1 only · 7 collected IDs",
                "All users · 14 collected IDs", ClearIdsDialog.NOTE);
        assertThat(probe.buttons()).containsExactly("Cancel", "Clear 7 IDs");
        assertThat(probe.enterButton()).isEqualTo("Cancel");
        assertThat(probe.click("Clear 7 IDs")).isEqualTo(ClearChoice.THIS_USER);

        onEdt(() -> {
            probe.find(ChoiceList.class).select(1);
            return null;
        });
        assertThat(probe.buttons()).containsExactly("Cancel", "Clear 14 IDs");
        assertThat(probe.click("Clear 14 IDs")).isEqualTo(ClearChoice.ALL_USERS);
        assertThat(probe.click("Cancel")).isEqualTo(ClearChoice.CANCEL);
    }

    @Test
    void addValueNamesTheUserAndAddsOnlyACompleteValue() throws Exception {
        ShellProbe<Optional<EnteredValue>> probe = ShellProbe.of(() -> ValueDialog.shell("User 1", Optional.empty()));

        assertThat(probe.title()).isEqualTo("Add a value for User 1");
        assertThat(probe.text()).containsSubsequence(ValueDialog.SENTENCE, "Argument", "Value", ValueDialog.NOTE);
        assertThat(probe.buttons()).containsExactly("Cancel", "Add value");
        assertThat(probe.enterButton()).isEqualTo("Add value");
        assertThat(onEdt(() -> probe.button("Add value").isEnabled())).isFalse();

        List<JTextField> fields = probe.findAll(JTextField.class);
        onEdt(() -> {
            fields.get(0).setText(" siteId ");
            fields.get(1).setText(" 3753 ");
            return null;
        });
        assertThat(onEdt(() -> probe.button("Add value").isEnabled())).isTrue();
        assertThat(probe.click("Add value")).contains(new EnteredValue("siteId", "3753"));
        assertThat(probe.click("Cancel")).isEmpty();
    }

    @Test
    void editValueStartsFromTheCurrentValue() throws Exception {
        ShellProbe<Optional<EnteredValue>> probe = ShellProbe.of(() -> ValueDialog.shell("bob",
                Optional.of(new EnteredValue("siteId", "1"))));

        assertThat(probe.title()).isEqualTo("Edit a value for bob");
        assertThat(probe.click("Save value")).contains(new EnteredValue("siteId", "1"));
    }
}
