package com.mcpscanner.ui.completion;

import java.awt.Component;
import java.util.Optional;
import java.util.function.Consumer;

interface CompletionDialogs {

    Optional<String> askForValues(Component parent, String argumentName, ValueSource source);

    @FunctionalInterface
    interface ValueSource {

        void ask(String typedSoFar, Consumer<ServerValues> showOnEdt);
    }
}
