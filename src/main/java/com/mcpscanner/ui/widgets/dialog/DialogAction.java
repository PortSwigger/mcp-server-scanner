package com.mcpscanner.ui.widgets.dialog;

import com.mcpscanner.ui.widgets.PrimaryActionButton;

import java.util.Objects;
import java.util.function.Supplier;

public final class DialogAction<A> {

    private final PrimaryActionButton button;
    private final Supplier<A> answer;

    private DialogAction(String label, Supplier<A> answer) {
        this.button = new PrimaryActionButton(label);
        this.button.setPrimary(false);
        this.answer = Objects.requireNonNull(answer, "answer");
    }

    public static <A> DialogAction<A> answering(String label, A answer) {
        return new DialogAction<>(label, () -> answer);
    }

    public static <A> DialogAction<A> computing(String label, Supplier<A> answer) {
        return new DialogAction<>(label, answer);
    }

    public PrimaryActionButton button() {
        return button;
    }

    A answer() {
        return answer.get();
    }
}
