package com.mcpscanner.ui.completion;

import java.util.function.Consumer;
import java.util.function.Supplier;

interface BackgroundValues {

    void run(Supplier<ServerValues> work, Consumer<ServerValues> showOnEdt);
}
