package com.mcpscanner.ui.completion;

import java.awt.Component;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

final class RecordingCompletionDialogs implements CompletionDialogs {

    record Shown(Component parent, String argumentName, ServerValues values) {
    }

    private final List<Shown> shown = new ArrayList<>();
    private Optional<String> typedValue = Optional.of("");
    private Optional<String> picked = Optional.empty();

    void typeValue(String value) {
        typedValue = Optional.of(value);
    }

    void closeWithoutAsking() {
        typedValue = Optional.empty();
    }

    void pick(String value) {
        picked = Optional.of(value);
    }

    List<Shown> shown() {
        return List.copyOf(shown);
    }

    @Override
    public Optional<String> askForValues(Component parent, String argumentName, ValueSource source) {
        typedValue.ifPresent(typed -> source.ask(typed, values -> shown.add(new Shown(parent, argumentName,
                values))));
        return picked;
    }
}
