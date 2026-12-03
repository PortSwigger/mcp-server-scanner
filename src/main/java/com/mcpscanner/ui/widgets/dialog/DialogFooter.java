package com.mcpscanner.ui.widgets.dialog;

import javax.swing.BorderFactory;
import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.JSeparator;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

final class DialogFooter extends JPanel {

    private static final int BUTTON_GAP = 8;

    <A> DialogFooter(Optional<JComponent> start, List<DialogAction<A>> actions, Consumer<A> answered) {
        super(new BorderLayout());
        add(new JSeparator(), BorderLayout.NORTH);
        JPanel row = new JPanel(new BorderLayout(BUTTON_GAP * 2, 0));
        row.setBorder(BorderFactory.createEmptyBorder(10, 16, 12, 16));
        start.ifPresent(component -> row.add(component, BorderLayout.CENTER));
        row.add(buttons(actions, answered), BorderLayout.EAST);
        add(row, BorderLayout.CENTER);
    }

    private static <A> JPanel buttons(List<DialogAction<A>> actions, Consumer<A> answered) {
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.TRAILING, BUTTON_GAP, 0));
        actions.forEach(action -> {
            action.button().addActionListener(event -> answered.accept(action.answer()));
            buttons.add(action.button());
        });
        return buttons;
    }
}
