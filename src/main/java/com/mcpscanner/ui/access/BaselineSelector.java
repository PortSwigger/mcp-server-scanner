package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessSnapshot;
import com.mcpscanner.checks.api.Principal;
import com.mcpscanner.ui.widgets.SelectionSizedComboBox;

import java.util.List;
import java.util.Objects;
import java.util.function.Consumer;
import java.util.stream.IntStream;

final class BaselineSelector extends SelectionSizedComboBox<BaselineSelector.Choice> {

    static final String TOOLTIP = "The user whose own calls and IDs every other user is compared with. "
            + "Changing it clears the results: run Check access again.";

    private boolean updating;

    BaselineSelector(Consumer<String> chosen) {
        describe(TOOLTIP);
        addActionListener(event -> {
            if (!updating && getSelectedItem() instanceof Choice choice) {
                chosen.accept(choice.id());
            }
        });
    }

    void show(AccessSnapshot snapshot, boolean running) {
        List<Choice> choices = snapshot.principals().stream().map(Choice::of).toList();
        updating = true;
        try {
            if (!choices.equals(currentChoices())) {
                removeAllItems();
                choices.forEach(this::addItem);
            }
            choices.stream().filter(choice -> choice.id().equals(snapshot.baselineId())).findFirst()
                    .ifPresent(this::setSelectedItem);
        } finally {
            updating = false;
        }
        setEnabled(choices.size() > 1 && !running);
    }

    private List<Choice> currentChoices() {
        return IntStream.range(0, getItemCount()).mapToObj(this::getItemAt)
                .filter(Objects::nonNull).toList();
    }

    record Choice(String id, String name) {
        static Choice of(Principal principal) {
            return new Choice(principal.id(), principal.name());
        }

        @Override
        public String toString() {
            return name;
        }
    }
}
