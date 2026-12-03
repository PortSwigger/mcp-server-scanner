package com.mcpscanner.ui.completion;

import com.mcpscanner.client.CompletionOutcome;
import com.mcpscanner.ui.widgets.Plurals;

import java.util.List;

record ServerValues(List<String> values, String heading) {

    static final String NO_VALUES = "The server suggested no values.";

    ServerValues {
        values = List.copyOf(values);
    }

    static ServerValues of(CompletionOutcome outcome) {
        if (outcome instanceof CompletionOutcome.Values values) {
            return values.values().isEmpty() ? message(NO_VALUES)
                    : new ServerValues(values.values(), heading(values));
        }
        if (outcome instanceof CompletionOutcome.Failed failed) {
            return failed(failed.reason());
        }
        return message(CompletionAvailability.NOT_ADVERTISED.unavailableReason());
    }

    static ServerValues failure(RuntimeException failure) {
        String reason = failure.getMessage();
        return failed(reason == null || reason.isBlank() ? failure.getClass().getSimpleName() : reason);
    }

    private static ServerValues failed(String reason) {
        return message("The server could not be asked: " + PrintableText.of(reason));
    }

    private static ServerValues message(String heading) {
        return new ServerValues(List.of(), heading);
    }

    private static String heading(CompletionOutcome.Values values) {
        int shown = values.values().size();
        String heading = Plurals.count(shown, "value") + " from the server";
        if (values.total() != null && values.total() > shown) {
            heading += " (" + values.total() + " in all)";
        }
        return Boolean.TRUE.equals(values.hasMore()) ? heading + ", more available" : heading;
    }
}
