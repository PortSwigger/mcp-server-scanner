package com.mcpscanner.ui.widgets.dialog;

import com.mcpscanner.ui.widgets.SwingHtmlGuard;

import javax.swing.BoxLayout;
import javax.swing.ButtonGroup;
import javax.swing.JPanel;
import javax.swing.JRadioButton;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;

public final class ChoiceList<T> extends JPanel {

    private final List<Option<T>> options = new ArrayList<>();
    private final List<Consumer<Optional<T>>> listeners = new ArrayList<>();
    private ButtonGroup group = new ButtonGroup();

    public record Choice<T>(String label, T value) {
    }

    private record Option<T>(JRadioButton button, T value) {
    }

    public ChoiceList(List<Choice<T>> choices) {
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        setOpaque(false);
        replaceChoices(choices);
    }

    public void replaceChoices(List<Choice<T>> choices) {
        removeAll();
        options.clear();
        group = new ButtonGroup();
        choices.forEach(this::addChoice);
        options.stream().findFirst().ifPresent(first -> first.button().setSelected(true));
        revalidate();
        repaint();
        notifyListeners();
    }

    public Optional<T> selected() {
        return options.stream().filter(option -> option.button().isSelected()).map(Option::value).findFirst();
    }

    public void select(int index) {
        options.get(index).button().setSelected(true);
    }

    public void onChange(Consumer<Optional<T>> listener) {
        listeners.add(listener);
    }

    private void addChoice(Choice<T> choice) {
        JRadioButton button = SwingHtmlGuard.literal(new JRadioButton(), choice.label());
        button.setOpaque(false);
        button.addItemListener(event -> notifyListeners());
        group.add(button);
        add(button);
        options.add(new Option<>(button, choice.value()));
    }

    private void notifyListeners() {
        Optional<T> chosen = selected();
        listeners.forEach(listener -> listener.accept(chosen));
    }
}
