package com.mcpscanner.ui.completion;

import javax.swing.SwingWorker;
import java.util.concurrent.ExecutionException;
import java.util.function.Consumer;
import java.util.function.Supplier;

final class SwingWorkerBackgroundValues implements BackgroundValues {

    @Override
    public void run(Supplier<ServerValues> work, Consumer<ServerValues> showOnEdt) {
        new SwingWorker<ServerValues, Void>() {
            @Override
            protected ServerValues doInBackground() {
                return work.get();
            }

            @Override
            protected void done() {
                showOnEdt.accept(outcome());
            }

            private ServerValues outcome() {
                try {
                    return get();
                } catch (InterruptedException interrupted) {
                    Thread.currentThread().interrupt();
                    return ServerValues.failure(new IllegalStateException("Interrupted"));
                } catch (ExecutionException failed) {
                    return ServerValues.failure(new IllegalStateException(failed.getCause()));
                }
            }
        }.execute();
    }
}
