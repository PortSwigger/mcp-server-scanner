package com.mcpscanner.ui.identities;

import com.mcpscanner.identity.Identity;
import com.mcpscanner.identity.IdentityRegistry;

import com.mcpscanner.ui.widgets.ShownName;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.Tooltips;
import javax.swing.BorderFactory;
import javax.swing.JButton;
import javax.swing.JLabel;
import javax.swing.JMenuItem;
import javax.swing.JPopupMenu;
import javax.swing.JRadioButtonMenuItem;
import javax.swing.SwingUtilities;
import java.awt.Component;
import java.awt.Dimension;
import java.awt.Font;

public final class ScanAsChip extends JButton {

    static final String TOOLTIP = "Scan runs as the primary user. Pick another user to scan as them.";

    private final IdentityRegistry registry;
    private final PrimaryUserChoice connectAs;
    private final Runnable registryChanged = () -> SwingUtilities.invokeLater(this::refresh);

    ScanAsChip(IdentityUiServices services) {
        SwingHtmlGuard.disableHtml(this);
        this.registry = services.registry();
        this.connectAs = new PrimaryUserChoice(services, () -> this);
        putClientProperty("JButton.buttonType", "borderless");
        addActionListener(event -> showMenu());
        registry.addListener(registryChanged);
        refresh();
    }

    public void dispose() {
        registry.removeListener(registryChanged);
    }

    public void refresh() {
        String name = registry.primaryUser().name();
        setText("Scan as " + ShownName.fit(this, name) + " ▾");
        Tooltips.set(this, ShownName.tooltip(this, name, TOOLTIP));
    }

    JPopupMenu menu() {
        JPopupMenu menu = new JPopupMenu();
        menu.add(heading("Scan as"));
        registry.identities().forEach(identity -> menu.add(scanAsItem(identity)));
        return menu;
    }

    private void showMenu() {
        JPopupMenu menu = menu();
        menu.show(this, 0, -menu.getPreferredSize().height);
    }

    private JMenuItem scanAsItem(Identity identity) {
        boolean current = connectAs.isCurrent(identity);
        boolean choosable = connectAs.canChoose(identity);
        JRadioButtonMenuItem item = SwingHtmlGuard.literal(new JRadioButtonMenuItem(),
                CredentialLabel.of(identity, current || choosable));
        item.setSelected(current);
        item.setEnabled(current || choosable);
        item.addActionListener(event -> connectAs.choose(identity.id()));
        return item;
    }

    private static JLabel heading(String text) {
        JLabel heading = SwingHtmlGuard.label(text);
        heading.setFont(heading.getFont().deriveFont(Font.BOLD));
        heading.setBorder(BorderFactory.createEmptyBorder(4, 8, 2, 8));
        heading.setAlignmentX(Component.CENTER_ALIGNMENT);
        heading.setMaximumSize(new Dimension(Integer.MAX_VALUE, heading.getPreferredSize().height));
        return heading;
    }
}
