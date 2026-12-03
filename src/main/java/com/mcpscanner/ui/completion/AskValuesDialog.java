package com.mcpscanner.ui.completion;

import com.mcpscanner.ui.widgets.DialogOwner;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.ThemeColors;
import com.mcpscanner.ui.widgets.dialog.ChoiceList;
import com.mcpscanner.ui.widgets.dialog.ChoiceList.Choice;
import com.mcpscanner.ui.widgets.dialog.DialogAction;
import com.mcpscanner.ui.widgets.dialog.DialogShell;

import javax.swing.BorderFactory;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JScrollPane;
import javax.swing.JTextField;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dimension;
import java.util.List;
import java.util.Objects;
import java.util.Optional;

final class AskValuesDialog implements CompletionDialogs {

    static final String TITLE = ValueCompletion.MENU_LABEL;
    static final String TYPED_LABEL = "Typed so far";
    static final String ASK = "Ask";
    static final String USE = "Copy this value";
    static final String NOT_ASKED = "Nothing has been sent yet.";
    static final String ASKING = "Asking the server…";
    private static final int VALUES_HEIGHT = 80;

    private final DialogOwner owner;

    AskValuesDialog(DialogOwner owner) {
        this.owner = Objects.requireNonNull(owner, "owner");
    }

    @Override
    public Optional<String> askForValues(Component parent, String argumentName, ValueSource source) {
        return shell(argumentName, source).ask(owner, parent);
    }

    static DialogShell<Optional<String>> shell(String argumentName, ValueSource source) {
        JTextField typed = new JTextField(20);
        typed.putClientProperty("JTextField.placeholderText", "May be empty");
        JButton ask = SwingHtmlGuard.button(ASK);
        JLabel heading = SwingHtmlGuard.label(NOT_ASKED);
        heading.setForeground(ThemeColors.muted());
        ChoiceList<String> values = new ChoiceList<>(List.of());
        DialogAction<Optional<String>> use = DialogAction.computing(USE, values::selected);
        values.onChange(chosen -> use.button().setEnabled(chosen.isPresent()));
        use.button().setEnabled(false);
        Runnable askServer = () -> {
            ask.setEnabled(false);
            heading.setText(ASKING);
            source.ask(typed.getText(), answer -> {
                heading.setText(answer.heading());
                values.replaceChoices(answer.values().stream()
                        .map(value -> new Choice<>(PrintableText.of(value), value)).toList());
                ask.setEnabled(true);
            });
        };
        ask.addActionListener(event -> askServer.run());
        typed.addActionListener(event -> askServer.run());
        return DialogShell.asking(TITLE, Optional.<String>empty())
                .saying(sentence(argumentName))
                .showing(typedRow(typed, ask))
                .showing(results(heading, values))
                .action(DialogAction.answering("Close", Optional.empty()))
                .enterAction(use)
                .focusFirst(typed);
    }

    static String sentence(String argumentName) {
        return "The server suggests values for " + PrintableText.of(argumentName) + " from what you have typed so "
                + "far.";
    }

    private static JPanel typedRow(JTextField typed, JButton ask) {
        JLabel label = SwingHtmlGuard.label(TYPED_LABEL);
        label.setLabelFor(typed);
        JPanel row = new JPanel(new BorderLayout(8, 0));
        row.setOpaque(false);
        row.add(label, BorderLayout.WEST);
        row.add(typed, BorderLayout.CENTER);
        row.add(ask, BorderLayout.EAST);
        return row;
    }

    private static JPanel results(JLabel heading, ChoiceList<String> values) {
        JScrollPane scroller = new JScrollPane(values);
        scroller.setBorder(BorderFactory.createEmptyBorder());
        scroller.setPreferredSize(new Dimension(DialogShell.CONTENT_WIDTH, VALUES_HEIGHT));
        JPanel results = new JPanel();
        results.setLayout(new BoxLayout(results, BoxLayout.Y_AXIS));
        results.setOpaque(false);
        heading.setAlignmentX(Component.LEFT_ALIGNMENT);
        scroller.setAlignmentX(Component.LEFT_ALIGNMENT);
        results.add(heading);
        results.add(scroller);
        return results;
    }
}
