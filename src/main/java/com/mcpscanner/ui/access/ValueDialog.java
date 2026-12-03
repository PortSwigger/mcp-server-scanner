package com.mcpscanner.ui.access;

import com.mcpscanner.identity.EnteredValue;
import com.mcpscanner.ui.widgets.DocumentChanges;
import com.mcpscanner.ui.widgets.LabeledForm;
import com.mcpscanner.ui.widgets.dialog.DialogAction;
import com.mcpscanner.ui.widgets.dialog.DialogShell;

import javax.swing.BorderFactory;
import javax.swing.JTextField;
import java.util.Optional;

final class ValueDialog {

    static final String SENTENCE = "Check access and Scan send this value wherever a tool takes this argument.";
    static final String NOTE = "The argument name must match the tool's schema exactly.";
    private static final int FIELD_COLUMNS = 28;

    private ValueDialog() {
    }

    static DialogShell<Optional<EnteredValue>> shell(String userName, Optional<EnteredValue> current) {
        JTextField argument = new JTextField(current.map(EnteredValue::argument).orElse(""), FIELD_COLUMNS);
        JTextField value = new JTextField(current.map(EnteredValue::value).orElse(""), FIELD_COLUMNS);
        DialogAction<Optional<EnteredValue>> save = DialogAction.computing(
                current.isPresent() ? "Save value" : "Add value", () -> entered(argument, value));
        Runnable enableSave = () -> save.button().setEnabled(entered(argument, value).isPresent());
        argument.getDocument().addDocumentListener(DocumentChanges.onChange(enableSave));
        value.getDocument().addDocumentListener(DocumentChanges.onChange(enableSave));
        enableSave.run();
        return DialogShell.asking(title(userName, current), Optional.<EnteredValue>empty())
                .saying(SENTENCE)
                .showing(form(argument, value))
                .note(NOTE)
                .action(DialogAction.answering("Cancel", Optional.empty()))
                .enterAction(save)
                .focusFirst(argument);
    }

    static String title(String userName, Optional<EnteredValue> current) {
        return (current.isPresent() ? "Edit a value for " : "Add a value for ") + userName;
    }

    private static LabeledForm form(JTextField argument, JTextField value) {
        LabeledForm form = new LabeledForm(90);
        form.setBorder(BorderFactory.createEmptyBorder());
        form.setOpaque(false);
        form.addRow("Argument", argument);
        form.addRow("Value", value);
        return form;
    }

    private static Optional<EnteredValue> entered(JTextField argument, JTextField value) {
        String name = argument.getText().trim();
        String text = value.getText().trim();
        return name.isEmpty() || text.isEmpty() ? Optional.empty() : Optional.of(new EnteredValue(name, text));
    }
}
