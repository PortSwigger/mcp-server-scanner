package com.mcpscanner.ui;

import com.mcpscanner.config.SignInServerApprovals;
import com.mcpscanner.ui.widgets.Edt;

import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.FlowLayout;
import java.util.Set;
import java.util.function.Predicate;

final class SignInServerApprovalRow extends JPanel {

    private final SignInServerApprovals approvals;
    private final Predicate<String> confirmed;
    private final JLabel approved = new JLabel();
    private final JButton approve = new JButton();

    SignInServerApprovalRow(SignInServerApprovals approvals, Predicate<String> confirmed) {
        super(new FlowLayout(FlowLayout.LEADING, 8, 0));
        this.approvals = approvals;
        this.confirmed = confirmed;
        setAlignmentX(LEFT_ALIGNMENT);
        add(approved);
        add(approve);
        approve.addActionListener(event -> approveAwaitingHost());
        approvals.addListener(() -> Edt.run(this::refresh));
        refresh();
    }

    String approvedText() {
        return approved.getText();
    }

    JButton approveButton() {
        return approve;
    }

    private void approveAwaitingHost() {
        approvals.awaitingApproval().filter(confirmed).ifPresent(approvals::approve);
    }

    private void refresh() {
        Set<String> hosts = approvals.approved();
        approved.setText("Approved sign-in servers: " + (hosts.isEmpty() ? "none" : String.join(", ", hosts)));
        approve.setVisible(approvals.awaitingApproval().isPresent());
        approvals.awaitingApproval().ifPresent(host -> approve.setText("Approve " + host + "…"));
    }
}
