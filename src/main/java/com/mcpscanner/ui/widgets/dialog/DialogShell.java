package com.mcpscanner.ui.widgets.dialog;

import com.mcpscanner.ui.widgets.DialogOwner;

import javax.swing.JComponent;
import javax.swing.JDialog;
import javax.swing.JPanel;
import javax.swing.KeyStroke;
import javax.swing.WindowConstants;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.Dialog;
import java.awt.Window;
import java.awt.event.KeyEvent;
import java.awt.event.WindowAdapter;
import java.awt.event.WindowEvent;
import java.util.ArrayList;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.concurrent.atomic.AtomicReference;
import java.util.function.Consumer;

public final class DialogShell<A> {

    public static final int CONTENT_WIDTH = 500;

    private final String title;
    private final A dismissed;
    private final List<JComponent> parts = new ArrayList<>();
    private final List<DialogAction<A>> actions = new ArrayList<>();
    private String sentence = "";
    private String warning;
    private String note;
    private JComponent footerStart;
    private DialogAction<A> enter;
    private JComponent firstFocus;
    private Optional<JDialog> open = Optional.empty();

    private DialogShell(String title, A dismissed) {
        this.title = Objects.requireNonNull(title, "title");
        this.dismissed = dismissed;
    }

    public static <A> DialogShell<A> asking(String title, A dismissed) {
        return new DialogShell<>(title, dismissed);
    }

    public DialogShell<A> saying(String sentence) {
        this.sentence = Objects.requireNonNull(sentence, "sentence");
        return this;
    }

    public DialogShell<A> showing(JComponent part) {
        parts.add(Objects.requireNonNull(part, "part"));
        return this;
    }

    public DialogShell<A> warning(String warning) {
        this.warning = warning;
        return this;
    }

    public DialogShell<A> note(String note) {
        this.note = note;
        return this;
    }

    public DialogShell<A> footerStart(JComponent footerStart) {
        this.footerStart = footerStart;
        return this;
    }

    public DialogShell<A> action(DialogAction<A> action) {
        actions.add(Objects.requireNonNull(action, "action"));
        return this;
    }

    public DialogShell<A> enterAction(DialogAction<A> action) {
        if (!actions.contains(action)) {
            action(action);
        }
        this.enter = action;
        return this;
    }

    public DialogShell<A> focusFirst(JComponent component) {
        this.firstFocus = component;
        return this;
    }

    public String title() {
        return title;
    }

    public JPanel panel(Consumer<A> answered) {
        enterAction().button().setPrimary(true);
        JPanel panel = new JPanel(new BorderLayout());
        panel.add(new DialogBody(title, sentence, parts, Optional.ofNullable(warning), Optional.ofNullable(note)),
                BorderLayout.CENTER);
        panel.add(new DialogFooter(Optional.ofNullable(footerStart), actions, answered), BorderLayout.SOUTH);
        return panel;
    }

    public A ask(DialogOwner owner, Component parent) {
        return ask(owner.of(parent));
    }

    public A ask(Window owner) {
        AtomicReference<A> answer = new AtomicReference<>(dismissed);
        JDialog dialog = new JDialog(owner, title, Dialog.ModalityType.APPLICATION_MODAL);
        dialog.setDefaultCloseOperation(WindowConstants.DISPOSE_ON_CLOSE);
        dialog.setContentPane(panel(chosen -> {
            answer.set(chosen);
            dialog.dispose();
        }));
        dialog.getRootPane().setDefaultButton(enterAction().button());
        dialog.getRootPane().registerKeyboardAction(event -> dialog.dispose(),
                KeyStroke.getKeyStroke(KeyEvent.VK_ESCAPE, 0), JComponent.WHEN_IN_FOCUSED_WINDOW);
        focusOnOpen(dialog);
        dialog.pack();
        dialog.setLocationRelativeTo(owner);
        open = Optional.of(dialog);
        try {
            dialog.setVisible(true);
        } finally {
            open = Optional.empty();
        }
        return answer.get();
    }

    public void withdraw() {
        open.ifPresent(JDialog::dispose);
    }

    private void focusOnOpen(JDialog dialog) {
        JComponent focus = firstFocus != null ? firstFocus : enterAction().button();
        dialog.addWindowListener(new WindowAdapter() {
            @Override
            public void windowOpened(WindowEvent event) {
                focus.requestFocusInWindow();
            }
        });
    }

    private DialogAction<A> enterAction() {
        if (enter == null) {
            throw new IllegalStateException("A dialog needs an Enter action: " + title);
        }
        return enter;
    }
}
