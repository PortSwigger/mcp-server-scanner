package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessMatrix;
import com.mcpscanner.access.AccessRow;
import com.mcpscanner.access.AccessSnapshot;
import com.mcpscanner.checks.api.AccessExpectation;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.ThemeColors;
import com.mcpscanner.ui.widgets.Tooltips;
import com.mcpscanner.ui.widgets.WrappingText;

import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JPanel;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.Optional;

final class CellDetailPane extends JPanel {

    static final String SEND_PAIR = "Send pair to Repeater";

    private final AccessMatrix matrix;
    private final PairSender pairs;
    private final WrappingText sentence = new WrappingText("");
    private final JButton notAProblem = SwingHtmlGuard.button(AccessDetailText.NOT_A_PROBLEM);
    private final JButton refuse = SwingHtmlGuard.button(AccessDetailText.SHOULD_BE_REFUSED);
    private final JButton sendPair = SwingHtmlGuard.button(SEND_PAIR);
    private Optional<AccessRow> row = Optional.empty();
    private CellActions actions = CellActions.NONE;

    CellDetailPane(AccessMatrix matrix, PairSender pairs) {
        super(new BorderLayout(12, 0));
        this.matrix = matrix;
        this.pairs = pairs;
        setBorder(BorderFactory.createCompoundBorder(
                BorderFactory.createMatteBorder(1, 0, 0, 0, ThemeColors.separator()),
                BorderFactory.createEmptyBorder(8, 10, 8, 10)));
        Tooltips.set(notAProblem, "Marks this item as fine for everyone, so it is no longer flagged");
        notAProblem.addActionListener(event -> expect(Optional.of(AccessExpectation.SHARED_BY_DESIGN)));
        refuse.addActionListener(event -> expect(actions.refusal()));
        sendPair.addActionListener(event -> row.ifPresent(value -> actions.pairWith()
                .ifPresent(principal -> pairs.send(value, principal))));
        add(sentence, BorderLayout.CENTER);
        add(buttons(), BorderLayout.EAST);
        setVisible(false);
    }

    void show(AccessSnapshot snapshot, Optional<AccessRow> selected, AccessColumn column) {
        row = selected;
        actions = selected.map(value -> CellActions.of(value, snapshot.result(value), column)).orElse(CellActions.NONE);
        sentence.setText(selected.map(value -> AccessDetailText.describe(value, snapshot.result(value), column))
                .orElse(""));
        notAProblem.setVisible(actions.notAProblem());
        refuse.setVisible(actions.refusal().isPresent());
        actions.refusal().ifPresent(expectation -> Tooltips.set(refuse, "Sets who should reach it to “"
                + ExpectationText.label(expectation, selected.orElseThrow().owner().name()) + "”"));
        sendPair.setVisible(actions.pairWith().isPresent());
        Optional<String> blocker = pairs.blocker(snapshot.connected());
        sendPair.setEnabled(blocker.isEmpty());
        Tooltips.set(sendPair, blocker.orElse("Sends the baseline's request and this user's request to Repeater"));
        setVisible(selected.isPresent());
    }

    String sentence() {
        return sentence.getText();
    }

    JButton notAProblemButton() {
        return notAProblem;
    }

    JButton refuseButton() {
        return refuse;
    }

    JButton sendPairButton() {
        return sendPair;
    }

    private void expect(Optional<AccessExpectation> expectation) {
        row.ifPresent(value -> expectation.ifPresent(chosen -> matrix.setExpectation(value.item().key(), chosen)));
    }

    private JPanel buttons() {
        JPanel buttons = new JPanel(new FlowLayout(FlowLayout.TRAILING, 6, 0));
        buttons.setOpaque(false);
        buttons.add(notAProblem);
        buttons.add(refuse);
        buttons.add(sendPair);
        return buttons;
    }
}
