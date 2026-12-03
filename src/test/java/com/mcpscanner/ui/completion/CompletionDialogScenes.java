package com.mcpscanner.ui.completion;

import com.mcpscanner.ui.widgets.dialog.DialogShell;

import javax.swing.JButton;
import javax.swing.JTextField;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

public final class CompletionDialogScenes {

    private CompletionDialogScenes() {
    }

    public static Map<String, Supplier<DialogShell<?>>> scenes() {
        return Map.of("ask-values", () -> AskValuesDialog.shell("language", (typed, show) ->
                show.accept(new ServerValues(List.of("python", "pytorch", "pyside"), "3 values from the server"))));
    }

    public static void askOnce(java.awt.Container panel) {
        com.mcpscanner.testutil.SwingTree.descendants(panel).stream().filter(JTextField.class::isInstance)
                .map(JTextField.class::cast).findFirst().ifPresent(field -> field.setText("py"));
        com.mcpscanner.testutil.SwingTree.descendants(panel).stream().filter(JButton.class::isInstance)
                .map(JButton.class::cast).filter(button -> AskValuesDialog.ASK.equals(button.getText()))
                .findFirst().ifPresent(JButton::doClick);
    }
}
