package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessSnapshot;
import com.mcpscanner.ui.widgets.HyperlinkLabel;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.ThemeColors;

import javax.swing.Box;
import javax.swing.JButton;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import java.awt.FlowLayout;
import java.awt.Insets;
import java.util.List;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Supplier;

final class NoComparisonHint extends JPanel {

    private static final String LINK = "Users";
    private static final Wording TICK_COMPARE = new Wording("Tick users in Compare with, or in ",
            ", to compare signed-in users too");
    private static final Wording ADD_USERS = new Wording("Add users in ", " to also compare other signed-in users");
    private static final Insets COMPACT = new Insets(1, 6, 1, 6);

    private final Supplier<OtherUsers> otherUsers;
    private final JLabel before = muted();
    private final HyperlinkLabel identities = new HyperlinkLabel(LINK);
    private final JLabel after = muted();
    private final JButton addPeer = compact("Add peer…");
    private final JButton addLower = compact("Add lower-privilege user…");
    private Optional<IdentityShortcuts> shortcuts = Optional.empty();

    NoComparisonHint(Supplier<OtherUsers> otherUsers) {
        super(new FlowLayout(FlowLayout.LEADING, 0, 0));
        this.otherUsers = otherUsers;
        setOpaque(false);
        identities.onActivate(() -> run(IdentityShortcuts::openIdentities));
        addPeer.addActionListener(event -> run(IdentityShortcuts::addPeer));
        addLower.addActionListener(event -> run(IdentityShortcuts::addLowerPrivilegeUser));
        List.of(before, identities, after, Box.createHorizontalStrut(8), addPeer, Box.createHorizontalStrut(4),
                addLower).forEach(this::add);
        enableShortcuts();
        showWording(TICK_COMPARE, false);
    }

    static String sentence() {
        return TICK_COMPARE.around(LINK);
    }

    void show(AccessSnapshot snapshot) {
        setVisible(CheckAccessReadiness.suggestsComparing(snapshot));
        OtherUsers users = otherUsers.get();
        showWording(wordingFor(users), users.count() == 0);
    }

    void setShortcuts(IdentityShortcuts value) {
        shortcuts = Optional.of(value);
        enableShortcuts();
    }

    HyperlinkLabel identitiesLink() {
        return identities;
    }

    JButton addPeerButton() {
        return addPeer;
    }

    JButton addLowerButton() {
        return addLower;
    }

    String text() {
        return before.getText() + identities.getText() + after.getText();
    }

    private static Wording wordingFor(OtherUsers users) {
        if (users.count() == 0) {
            return ADD_USERS;
        }
        if (!users.awaitingCredential().isEmpty()) {
            return needingCredential(users.awaitingCredential());
        }
        return TICK_COMPARE;
    }

    private static Wording needingCredential(List<String> names) {
        String verb = names.size() == 1 ? " needs" : " need";
        return new Wording(NameList.joined(names) + verb + " a credential in ", " to be compared");
    }

    private void showWording(Wording wording, boolean offerToAdd) {
        before.setText(wording.before());
        after.setText(wording.after());
        addPeer.setVisible(offerToAdd);
        addLower.setVisible(offerToAdd);
    }

    private void run(Consumer<IdentityShortcuts> shortcut) {
        shortcuts.ifPresent(shortcut);
    }

    private void enableShortcuts() {
        List.<JComponent>of(identities, addPeer, addLower)
                .forEach(control -> control.setEnabled(shortcuts.isPresent()));
    }

    private static JButton compact(String text) {
        JButton button = SwingHtmlGuard.button(text);
        button.setMargin(COMPACT);
        return button;
    }

    private static JLabel muted() {
        JLabel label = new JLabel();
        label.setForeground(ThemeColors.muted());
        return label;
    }

    private record Wording(String before, String after) {
        String around(String link) {
            return before + link + after;
        }
    }
}
