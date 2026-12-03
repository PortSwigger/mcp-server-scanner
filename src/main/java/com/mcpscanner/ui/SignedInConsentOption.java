package com.mcpscanner.ui;

import com.mcpscanner.config.SignedInConsentSetting;
import com.mcpscanner.ui.widgets.Edt;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;

import javax.swing.BoxLayout;
import javax.swing.JCheckBox;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;

final class SignedInConsentOption extends JPanel {

    static final String LABEL = "Test OAuth consent with my sign-in";
    static final String HINT = "This project only. The check uses your sign-in to get a token in your name, then "
            + "revokes it, and registers and deletes probe OAuth clients. Close any extra consent tab; "
            + "don't approve it.";
    static final String APPROVAL_HINT = "Your sign-in is used only at an authorization server on the MCP server's "
            + "own host, or one you signed in to at Connect or approved here.";

    private final JCheckBox checkbox = SwingHtmlGuard.literal(new JCheckBox(), LABEL);

    SignedInConsentOption(SignedInConsentSetting setting) {
        setLayout(new BoxLayout(this, BoxLayout.Y_AXIS));
        setAlignmentX(LEFT_ALIGNMENT);
        checkbox.setSelected(setting.optedIn());
        checkbox.addActionListener(event -> setting.optIn(checkbox.isSelected()));
        setting.addListener(optedIn -> Edt.run(() -> checkbox.setSelected(optedIn)));
        add(SettingsPanel.checkboxRow(checkbox));
        add(SettingsPanel.explanation(HINT));
        add(SettingsPanel.explanation(APPROVAL_HINT));
        add(new SignInServerApprovalRow(setting.approvals(),
                host -> SignInServerApprovalDialog.shell(host).ask(SwingUtilities.getWindowAncestor(this))));
    }
}
