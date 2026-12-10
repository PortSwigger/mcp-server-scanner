package com.mcpscanner.ui.widgets.dialog;

import org.junit.jupiter.api.Test;

import javax.swing.JCheckBox;
import javax.swing.JDialog;
import javax.swing.SwingUtilities;
import java.awt.GraphicsEnvironment;
import java.awt.Window;
import java.util.Arrays;
import java.util.List;
import java.util.concurrent.CompletableFuture;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;
import static org.junit.jupiter.api.Assumptions.assumeFalse;
import static java.time.Duration.ofSeconds;

class DialogShellTest {

    @Test
    void withdrawingAnOpenDialogClosesItWithTheDismissedAnswer() throws Exception {
        assumeFalse(GraphicsEnvironment.isHeadless());
        DialogShell<String> shell = DialogShell.asking("Still true?", "dismissed").saying("s")
                .enterAction(DialogAction.answering("Act", "acted"));
        CompletableFuture<String> answer = new CompletableFuture<>();
        SwingUtilities.invokeLater(() -> answer.complete(shell.ask((Window) null)));
        await().atMost(ofSeconds(5)).until(() -> openDialogTitled("Still true?"));

        SwingUtilities.invokeLater(shell::withdraw);

        assertThat(answer.get(5, java.util.concurrent.TimeUnit.SECONDS)).isEqualTo("dismissed");
        assertThat(openDialogTitled("Still true?")).isFalse();
    }

    @Test
    void withdrawingWhenNoDialogIsOpenDoesNothing() {
        DialogShell.asking("Never shown", "dismissed").saying("s")
                .enterAction(DialogAction.answering("Act", "acted")).withdraw();
    }

    private static boolean openDialogTitled(String title) {
        return Arrays.stream(Window.getWindows()).anyMatch(window -> window instanceof JDialog dialog
                && dialog.isShowing() && title.equals(dialog.getTitle()));
    }

    @Test
    void showsTitleSentencePartsWarningAndNoteInThatOrder() throws Exception {
        ShellProbe<String> probe = ShellProbe.of(() -> DialogShell.asking("Do it?", "no")
                .saying("It will be done.")
                .showing(new FactList(List.of(new FactList.Fact("As", "alice"))))
                .warning("Cannot be undone.")
                .note("Labels are advisory.")
                .action(DialogAction.answering("Cancel", "no"))
                .enterAction(DialogAction.answering("Do it", "yes")));

        assertThat(probe.text()).containsSubsequence("Do it?", "It will be done.", "As", "alice",
                "Cannot be undone.", "Labels are advisory.");
        assertThat(probe.warnings()).containsExactly("Cannot be undone.");
    }

    @Test
    void buttonsKeepTheirOrderAndOnlyTheEnterActionIsEmphasised() throws Exception {
        ShellProbe<String> probe = ShellProbe.of(() -> DialogShell.asking("Do it?", "no").saying("s")
                .enterAction(DialogAction.answering("Cancel", "no"))
                .action(DialogAction.answering("Do it", "yes")));

        assertThat(probe.buttons()).containsExactly("Cancel", "Do it");
        assertThat(probe.enterButton()).isEqualTo("Cancel");
        assertThat(probe.button("Do it")).matches(button -> !((com.mcpscanner.ui.widgets.PrimaryActionButton) button)
                .isPrimary());
    }

    @Test
    void eachButtonAnswersWithItsOwnAnswerComputedWhenClicked() throws Exception {
        JCheckBox remember = new JCheckBox("Remember");
        ShellProbe<Boolean> probe = ShellProbe.of(() -> DialogShell.asking("Remember?", false).saying("s")
                .footerStart(remember)
                .action(DialogAction.answering("Cancel", false))
                .enterAction(DialogAction.computing("Save", remember::isSelected)));

        assertThat(probe.click("Save")).isFalse();
        ShellProbe.onEdt(() -> {
            remember.setSelected(true);
            return null;
        });
        assertThat(probe.click("Save")).isTrue();
        assertThat(probe.text()).contains("Remember");
    }

    @Test
    void serverTextInTheTitleAndPartsRendersLiterally() throws Exception {
        ShellProbe<String> probe = ShellProbe.of(() -> DialogShell.asking("<html><img src=x>", "no").saying("s")
                .showing(new FactList(List.of(new FactList.Fact("<html>l", "<html>v"))))
                .showing(new CallTable(List.of("Tool"), List.of(List.of("<html><b>x"))))
                .showing(new ChoiceList<>(List.of(new ChoiceList.Choice<>("<html>c", "c"))))
                .enterAction(DialogAction.answering("OK", "ok")));

        assertThat(probe.rendersHtmlLiterally()).isTrue();
        assertThat(probe.text()).contains("<html><img src=x>");
    }

    @Test
    void aDialogWithoutAnEnterActionIsRefused() {
        assertThatThrownBy(() -> ShellProbe.of(() -> DialogShell.asking("t", "no").saying("s")
                .action(DialogAction.answering("OK", "ok")))).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void choiceListSelectsTheFirstChoiceAndReportsChanges() throws Exception {
        ChoiceList<Integer> choices = ShellProbe.onEdt(() -> new ChoiceList<>(List.of(
                new ChoiceList.Choice<>("one", 1), new ChoiceList.Choice<>("two", 2))));
        List<Integer> seen = new java.util.concurrent.CopyOnWriteArrayList<>();
        ShellProbe.onEdt(() -> {
            choices.onChange(chosen -> chosen.ifPresent(seen::add));
            choices.select(1);
            return null;
        });

        assertThat(ShellProbe.onEdt(choices::selected)).contains(2);
        assertThat(seen).contains(2);
    }

    @Test
    void callTableShowsColumnsAndRows() throws Exception {
        ShellProbe<String> probe = ShellProbe.of(() -> DialogShell.asking("t", "no").saying("s")
                .showing(new CallTable(List.of("As", "Tool"), List.of(List.of("alice", "delete_note"))))
                .enterAction(DialogAction.answering("OK", "ok")));

        assertThat(probe.tableRows()).containsExactly(List.of("As", "Tool"), List.of("alice", "delete_note"));
    }
}
