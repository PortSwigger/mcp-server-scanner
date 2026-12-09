package com.mcpscanner.ui.identities;

import com.mcpscanner.checks.api.crossidentity.SyntheticLabel;
import com.mcpscanner.identity.Identity;
import com.mcpscanner.identity.IdentityRegistry;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.Tooltips;

import javax.swing.JButton;
import javax.swing.JCheckBoxMenuItem;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import javax.swing.SwingUtilities;

public final class CompareWithButton extends JButton {

    static final String TOOLTIP = "The signed-in users Check access replays each item as. It always compares "
            + SyntheticLabel.ALWAYS_COMPARED + " too.";

    private final IdentityRegistry registry;
    private final CredentialReadiness readiness;
    private final IdentityCommands commands;
    private final Runnable registryChanged = () -> SwingUtilities.invokeLater(this::refresh);

    CompareWithButton(IdentityUiServices services, IdentityCommands commands) {
        SwingHtmlGuard.disableHtml(this);
        this.registry = services.registry();
        this.commands = commands;
        this.readiness = new CredentialReadiness(services);
        Tooltips.set(this, TOOLTIP);
        addActionListener(event -> menu().show(this, 0, getHeight()));
        registry.addListener(registryChanged);
        refresh();
    }

    public void dispose() {
        registry.removeListener(registryChanged);
    }

    public void refresh() {
        setText(CompareWithText.of(registry.compared().stream().map(Identity::name).toList(),
                getFontMetrics(getFont())));
        setVisible(registry.otherUserCount() > 0);
    }

    public JPopupMenu menu() {
        JPopupMenu menu = new JPopupMenu();
        registry.otherUsers().forEach(identity -> menu.add(tick(identity)));
        return menu;
    }

    private JMenuItem tick(Identity identity) {
        boolean ready = readiness.hasCredentials(identity);
        JCheckBoxMenuItem item = SwingHtmlGuard.literal(new JCheckBoxMenuItem(), CredentialLabel.of(identity, ready));
        item.setSelected(identity.compared());
        item.setEnabled(ready);
        item.addActionListener(event -> commands.setCompared(identity, item.isSelected()));
        return item;
    }
}
