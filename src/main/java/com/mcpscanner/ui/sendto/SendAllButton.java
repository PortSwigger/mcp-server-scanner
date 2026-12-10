package com.mcpscanner.ui.sendto;

import com.mcpscanner.ui.widgets.PrimaryActionButton;
import com.mcpscanner.ui.widgets.Tooltips;

import javax.swing.JPanel;
import javax.swing.JPopupMenu;
import javax.swing.SwingUtilities;
import java.awt.FlowLayout;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Supplier;

public final class SendAllButton<T> extends JPanel {

    private static final String LABEL = "Send all shown ▾";

    private final PrimaryActionButton button = new PrimaryActionButton(LABEL);
    private final String noun;
    private final Supplier<List<T>> shown;
    private SendToBinding<T> binding;
    private SendAllMenu menu;

    public SendAllButton(String noun, Supplier<List<T>> shown) {
        super(new FlowLayout(FlowLayout.LEFT, 0, 0));
        this.noun = Objects.requireNonNull(noun);
        this.shown = Objects.requireNonNull(shown);
        setOpaque(false);
        button.setPrimary(false);
        Tooltips.set(button, "Send the request for every " + noun + " listed (the filter applies) to a Burp tool."
                + " Nothing is sent to the server.");
        button.addActionListener(event -> openDropdown());
        add(button);
    }

    public void bind(SendToBinding<T> binding, SendAllMenu menu) {
        this.binding = Objects.requireNonNull(binding);
        this.menu = Objects.requireNonNull(menu);
    }

    public Optional<JPopupMenu> dropdown() {
        List<T> items = shown.get();
        if (binding == null || items.isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(menu.popupFor(binding.batchOf(items, noun), this::showProgress));
    }

    private void showProgress(int done, int total) {
        SwingUtilities.invokeLater(() -> {
            boolean sending = done < total;
            button.setText(sending ? "Sending " + done + " of " + total + "…" : LABEL);
            button.setEnabled(!sending);
        });
    }

    private void openDropdown() {
        dropdown().ifPresent(popup -> popup.show(button, 0, button.getHeight()));
    }
}
