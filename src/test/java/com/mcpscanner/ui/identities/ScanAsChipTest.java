package com.mcpscanner.ui.identities;

import com.mcpscanner.auth.BearerTokenAuthStrategy;
import com.mcpscanner.identity.Identity;
import com.mcpscanner.identity.IdentityAuthKind;
import com.mcpscanner.identity.IdentityRole;
import com.mcpscanner.testutil.SwingTree;
import com.mcpscanner.ui.widgets.MiddleEllipsis;
import com.mcpscanner.ui.widgets.Tooltips;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

import javax.swing.JLabel;
import javax.swing.JPopupMenu;
import javax.swing.JRadioButtonMenuItem;
import java.awt.Component;
import java.util.List;

import static com.mcpscanner.ui.identities.IdentitiesHarness.fromEdt;
import static com.mcpscanner.ui.identities.IdentitiesHarness.onEdt;
import static org.assertj.core.api.Assertions.assertThat;

class ScanAsChipTest {

    private final IdentitiesHarness harness = new IdentitiesHarness();

    @AfterEach
    void tearDown() {
        harness.close();
    }

    @Test
    void isShownEvenWhileThePrimaryUserIsTheOnlyUser() throws Exception {
        ScanAsChip chip = chip();

        assertThat(fromEdt(chip::isVisible)).isTrue();
        assertThat(fromEdt(chip::getText)).isEqualTo("Scan as User 1 ▾");
    }

    @Test
    void namesOnlyTheScanAsUserEvenWhileUsersAreCompared() throws Exception {
        signedIn(harness.add("bob", IdentityRole.PEER, IdentityAuthKind.BEARER));
        ScanAsChip chip = chip();

        assertThat(fromEdt(chip::getText)).isEqualTo("Scan as User 1 ▾");
        assertThat((String) fromEdt(chip::getToolTipText)).isEqualTo(Tooltips.text(ScanAsChip.TOOLTIP))
                .doesNotContain("ompare").doesNotContain("No credential");
    }

    @Test
    void aLongScanAsNameIsShortenedInTheMiddleAndNamedInFullInTheTooltip() throws Exception {
        String longName = "a-very-long-user-name-from-the-identity-provider@example.com";
        harness.registry.update(harness.userOne().withName(longName));
        ScanAsChip chip = chip();

        assertThat(fromEdt(chip::getText)).startsWith("Scan as ").contains(MiddleEllipsis.ELLIPSIS)
                .doesNotContain(longName);
        assertThat((String) fromEdt(chip::getToolTipText)).contains(longName);
    }

    @Test
    void itsMenuHasOnlyTheScanAsChoicesAndNoCompareItems() throws Exception {
        signedIn(harness.add("bob", IdentityRole.PEER, IdentityAuthKind.BEARER));
        ScanAsChip chip = chip();

        List<String> entries = fromEdt(() -> SwingTree.descendants(chip.menu()).stream()
                .filter(component -> component.getParent() instanceof JPopupMenu)
                .map(ScanAsChipTest::describe).toList());

        assertThat(entries).containsExactly("heading Scan as", "radio User 1 on", "radio bob off");
    }

    @Test
    void usersWithoutCredentialsAreDisabledAndSayWhy() throws Exception {
        harness.add("Peer", IdentityRole.PEER, IdentityAuthKind.BEARER);
        ScanAsChip chip = chip();

        JRadioButtonMenuItem radio = fromEdt(() -> radios(chip).get(1));
        assertThat(radio.getText()).isEqualTo("Peer " + CredentialLabel.NEEDS_CREDENTIALS);
        assertThat(radio.isEnabled()).isFalse();
    }

    @Test
    void choosingScanAsWhileDisconnectedSwitchesTheConnectAsUser() throws Exception {
        Identity bob = signedIn(harness.add("bob", IdentityRole.PEER, IdentityAuthKind.BEARER));
        ScanAsChip chip = chip();

        onEdt(() -> radios(chip).get(1).doClick());
        onEdt(() -> { });

        assertThat(harness.registry.primaryUser().id()).isEqualTo(bob.id());
        assertThat(harness.reconnectPrompts).isEmpty();
        assertThat(fromEdt(chip::getText)).isEqualTo("Scan as bob ▾");
    }

    @Test
    void choosingScanAsWhileConnectedSharesTheReconnectConfirmation() throws Exception {
        Identity bob = signedIn(harness.add("bob", IdentityRole.PEER, IdentityAuthKind.BEARER));
        harness.connected.set(true);
        ScanAsChip chip = chip();

        onEdt(() -> radios(chip).get(1).doClick());

        assertThat(harness.reconnectPrompts).containsExactly("User 1 -> bob");
        assertThat(harness.registry.primaryUser().id()).isEqualTo(bob.id());
        assertThat(harness.reconnects).hasValue(1);
    }

    @Test
    void aDisposedChipStopsFollowingTheRegistry() throws Exception {
        ScanAsChip chip = chip();

        String before = fromEdt(chip::getText);
        onEdt(chip::dispose);
        Identity bob = harness.add("bob", IdentityRole.PEER, IdentityAuthKind.BEARER);
        harness.registry.setCredential(bob.id(), new com.mcpscanner.auth.BearerTokenAuthStrategy("t"));
        onEdt(() -> { });

        assertThat(fromEdt(chip::getText)).isEqualTo(before);
    }

    private ScanAsChip chip() throws Exception {
        return fromEdt(() -> new ScanAsChip(harness.services));
    }

    private static List<JRadioButtonMenuItem> radios(ScanAsChip chip) {
        return SwingTree.descendants(chip.menu()).stream().filter(JRadioButtonMenuItem.class::isInstance)
                .map(JRadioButtonMenuItem.class::cast).toList();
    }

    private static String describe(Component component) {
        if (component instanceof JRadioButtonMenuItem radio) {
            return "radio " + radio.getText() + (radio.isSelected() ? " on" : " off");
        }
        if (component instanceof JLabel label) {
            return "heading " + label.getText();
        }
        return component.getClass().getSimpleName();
    }

    private Identity signedIn(Identity identity) {
        harness.registry.setCredential(identity.id(), new BearerTokenAuthStrategy(identity.name() + "-token"));
        return identity;
    }
}
