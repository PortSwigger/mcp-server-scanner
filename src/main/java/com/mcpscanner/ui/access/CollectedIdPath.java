package com.mcpscanner.ui.access;

import com.mcpscanner.identity.MinedPass;
import com.mcpscanner.identity.MinedValue;
import com.mcpscanner.identity.OwnedValue;
import com.mcpscanner.identity.SentValue;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.List;
import java.util.Optional;

final class CollectedIdPath {

    static final String ENTERED = "Entered by hand.";
    private static final String ARROW = " → ";
    private static final String THIS_ID = " (this ID)";

    private final String user;
    private final List<MinedValue> userValues;

    private CollectedIdPath(String user, List<MinedValue> userValues) {
        this.user = user;
        this.userValues = List.copyOf(userValues);
    }

    static String describe(String user, OwnedValue selected, List<MinedValue> userValues) {
        return selected instanceof MinedValue mined ? new CollectedIdPath(user, userValues).describe(mined) : ENTERED;
    }

    private String describe(MinedValue selected) {
        List<MinedValue> chain = chainTo(selected);
        List<String> steps = new ArrayList<>();
        for (int index = 0; index < chain.size(); index++) {
            steps.add(step(chain.get(index), index == 0));
        }
        return String.join(ARROW, steps) + THIS_ID;
    }

    private List<MinedValue> chainTo(MinedValue selected) {
        Deque<MinedValue> chain = new ArrayDeque<>(List.of(selected));
        Optional<MinedValue> parent = parentOf(selected);
        while (parent.isPresent() && !chain.contains(parent.get())) {
            chain.addFirst(parent.get());
            parent = parentOf(parent.get());
        }
        return List.copyOf(chain);
    }

    private Optional<MinedValue> parentOf(MinedValue child) {
        return sent(child).flatMap(sent -> userValues.stream()
                .filter(value -> value.argument().equals(sent.argument()) && value.value().equals(sent.value()))
                .findFirst());
    }

    private String step(MinedValue value, boolean first) {
        return caller(value, first) + value.source().operation() + sentText(value, first) + ARROW
                + value.argument() + " " + value.value() + " at " + value.source().fieldPath();
    }

    private String caller(MinedValue value, boolean first) {
        Optional<String> pass = value.source().pass().map(found -> "Pass " + found.number());
        if (!first) {
            return pass.map(text -> text + ": ").orElse("");
        }
        return pass.map(text -> text + " as ").orElse("As ") + user + ": ";
    }

    private static String sentText(MinedValue value, boolean first) {
        return sent(value).map(sent -> first ? ", sent " + sent.argument() + " " + sent.value()
                : ", sent that " + sent.argument()).orElse("");
    }

    private static Optional<SentValue> sent(MinedValue value) {
        return value.source().pass().flatMap(MinedPass::sent);
    }
}
