package com.mcpscanner.ui.completion;

import com.mcpscanner.ui.widgets.dialog.ChoiceList;
import com.mcpscanner.ui.widgets.dialog.ShellProbe;
import org.junit.jupiter.api.Test;

import javax.swing.JTextField;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

import static com.mcpscanner.ui.widgets.dialog.ShellProbe.onEdt;
import static org.assertj.core.api.Assertions.assertThat;

class AskValuesDialogTest {

    private final List<String> asked = new ArrayList<>();

    @Test
    void sendsNothingUntilAskThenOffersEachValueToPick() throws Exception {
        ShellProbe<Optional<String>> probe = ShellProbe.of(() -> AskValuesDialog.shell("language", (typed, show) -> {
            asked.add(typed);
            show.accept(new ServerValues(List.of("python", "py\nspoof"), "2 values from the server"));
        }));

        assertThat(probe.title()).isEqualTo("Ask server for values");
        assertThat(probe.text()).containsSubsequence(
                "The server suggests values for language from what you have typed so far.", "Typed so far",
                AskValuesDialog.NOT_ASKED);
        assertThat(asked).isEmpty();
        assertThat(onEdt(() -> probe.button(AskValuesDialog.USE).isEnabled())).isFalse();

        onEdt(() -> {
            probe.find(JTextField.class).setText("py");
            return null;
        });
        probe.press("Ask");

        assertThat(asked).containsExactly("py");
        assertThat(probe.text()).containsSubsequence("2 values from the server", "python", "py\\nspoof");
        assertThat(probe.buttons()).containsExactly("Close", "Copy this value");
        assertThat(probe.enterButton()).isEqualTo("Copy this value");
        assertThat(probe.click("Copy this value")).contains("python");

        onEdt(() -> {
            probe.find(ChoiceList.class).select(1);
            return null;
        });
        assertThat(probe.click("Copy this value")).contains("py\nspoof");
        assertThat(probe.click("Close")).isEmpty();
    }

    @Test
    void enterInTheTypedFieldAsksAndAFailureLeavesNothingToPick() throws Exception {
        ShellProbe<Optional<String>> probe = ShellProbe.of(() -> AskValuesDialog.shell("<html>x", (typed, show) -> {
            asked.add(typed);
            show.accept(new ServerValues(List.of(), "The server could not be asked: HTTP 500"));
        }));

        onEdt(() -> {
            probe.find(JTextField.class).postActionEvent();
            return null;
        });

        assertThat(asked).containsExactly("");
        assertThat(probe.text()).contains("The server could not be asked: HTTP 500", "<html>x");
        assertThat(onEdt(() -> probe.button(AskValuesDialog.USE).isEnabled())).isFalse();
        assertThat(probe.rendersHtmlLiterally()).isTrue();
    }
}
