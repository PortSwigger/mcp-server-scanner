package com.mcpscanner.ui;

import com.mcpscanner.ui.widgets.Plurals;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.dialog.CallTable;
import com.mcpscanner.ui.widgets.dialog.DialogAction;
import com.mcpscanner.ui.widgets.dialog.DialogShell;

import javax.swing.JCheckBox;
import java.util.List;

public final class DestructiveScanConfirmation {

    static final String DONT_ASK_AGAIN = "Don't ask again for this server";
    static final String ADVISORY = "The server's own labels are advisory and may understate the risk.";
    static final String CALL_WARNING = "Each call can change, create or delete data on the target, and cannot be "
            + "undone.";
    static final String REPLAY_WARNING = "Each replay repeats the call's effect. It can change, create or delete "
            + "data on the target, and cannot be undone.";
    static final String COLLECTING_WARNING = "These calls carry real IDs. They can change, create or delete data on "
            + "the target, and cannot be undone.";
    static final String COLLECTING_NOTE = "A later pass asks again only if it finds IDs not shown here. Refusing "
            + "stops write calls for the rest of this run; read-only calls carry on.";
    private static final Result REFUSED = new Result(false, false);

    private DestructiveScanConfirmation() {
    }

    static DialogShell<Result> shell(Lines lines) {
        Purpose purpose = lines.purpose();
        JCheckBox dontAskAgain = SwingHtmlGuard.literal(new JCheckBox(), DONT_ASK_AGAIN);
        DialogShell<Result> shell = DialogShell.asking(purpose.title, REFUSED)
                .saying(lines.sentence())
                .showing(new CallTable(lines.columns(), lines.rows()))
                .warning(purpose.warning)
                .note(purpose.note)
                .enterAction(DialogAction.answering(purpose.refuseLabel, REFUSED))
                .action(DialogAction.computing(purpose.proceedLabel(lines.rows().size()),
                        () -> new Result(true, lines.offerDontAskAgain() && dontAskAgain.isSelected())));
        return lines.offerDontAskAgain() ? shell.footerStart(dontAskAgain) : shell;
    }

    public record Result(boolean proceed, boolean dontAskAgain) {}

    public record Lines(String sentence, List<String> columns, List<List<String>> rows, Purpose purpose) {
        public Lines {
            columns = List.copyOf(columns);
            rows = rows.stream().map(List::copyOf).toList();
        }

        public boolean offerDontAskAgain() {
            return purpose.offerDontAskAgain;
        }
    }

    public enum Purpose {
        SCAN("Scan write tools?", "Cancel", "Scan with %s", "write tool", CALL_WARNING, ADVISORY, true),
        SCAN_WITH_MINED_VALUES("Scan write tools?", "Cancel", "Scan with %s", "write tool", CALL_WARNING,
                ADVISORY, false),
        MINING("Send these write calls while collecting?", "Refuse write calls", "Send %s", "write call",
                COLLECTING_WARNING, COLLECTING_NOTE, false),
        CHECK_ACCESS("Replay write tools as other users?", "Cancel", "Replay %s", "write tool", REPLAY_WARNING,
                ADVISORY, true),
        CHECK_ACCESS_WITH_MINED_VALUES("Replay write tools as other users?", "Cancel", "Replay %s", "write tool",
                REPLAY_WARNING, ADVISORY, false);

        private final String title;
        private final String refuseLabel;
        private final String proceedFormat;
        private final String unit;
        private final String warning;
        private final String note;
        private final boolean offerDontAskAgain;

        Purpose(String title, String refuseLabel, String proceedFormat, String unit, String warning, String note,
                boolean offerDontAskAgain) {
            this.title = title;
            this.refuseLabel = refuseLabel;
            this.proceedFormat = proceedFormat;
            this.unit = unit;
            this.warning = warning;
            this.note = note;
            this.offerDontAskAgain = offerDontAskAgain;
        }

        public String title() {
            return title;
        }

        public String refuseLabel() {
            return refuseLabel;
        }

        public String proceedLabel(int count) {
            return proceedFormat.formatted(Plurals.count(count, unit));
        }

        String counted(int count) {
            return Plurals.count(count, unit);
        }
    }
}
