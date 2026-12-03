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

import javax.swing.JCheckBoxMenuItem;
import javax.swing.JPopupMenu;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.IntStream;

import static com.mcpscanner.ui.identities.IdentitiesHarness.fromEdt;
import static com.mcpscanner.ui.identities.IdentitiesHarness.onEdt;
import static org.assertj.core.api.Assertions.assertThat;

class CompareWithButtonTest {

    private final IdentitiesHarness harness = new IdentitiesHarness();
    private final List<String> errors = new ArrayList<>();

    @AfterEach
    void tearDown() {
        harness.close();
    }

    @Test
    void namesTheComparedUsers() throws Exception {
        signedIn(harness.add("bob", IdentityRole.PEER, IdentityAuthKind.BEARER));
        signedIn(harness.add("carol", IdentityRole.LOWER, IdentityAuthKind.BEARER));
        CompareWithButton button = button();

        assertThat(fromEdt(button::isVisible)).isTrue();
        assertThat(fromEdt(button::getText)).isEqualTo("Compare with bob, carol ▾");
        assertThat((String) fromEdt(button::getToolTipText)).isEqualTo(Tooltips.text(CompareWithButton.TOOLTIP))
                .contains("No credential").contains("Fake token");
    }

    @Test
    void shortensALongListOfComparedUsers() throws Exception {
        IntStream.rangeClosed(1, 5).forEach(n -> signedIn(harness.add("u" + n, IdentityRole.PEER,
                IdentityAuthKind.BEARER)));
        CompareWithButton button = button();

        assertThat(fromEdt(button::getText)).isEqualTo("Compare with u1, u2, u3 +2 more ▾");
    }

    @Test
    void cutsLongNamesInTheMiddleSoTheButtonFitsANarrowToolbar() throws Exception {
        IntStream.rangeClosed(1, 8).forEach(n -> signedIn(harness.add("reporting-analyst-with-a-long-name-" + n,
                IdentityRole.PEER, IdentityAuthKind.BEARER)));
        CompareWithButton button = button();

        assertThat(fromEdt(button::getText)).contains(MiddleEllipsis.ELLIPSIS).endsWith(" +5 more ▾");
        assertThat(fromEdt(() -> button.getPreferredSize().width)).isLessThan(560);
    }

    @Test
    void saysWhenNoSignedInUserIsCompared() throws Exception {
        Identity bob = harness.add("bob", IdentityRole.PEER, IdentityAuthKind.BEARER);
        harness.registry.update(bob.withCompared(false));
        CompareWithButton button = button();

        assertThat(fromEdt(button::getText)).isEqualTo("Compare with no signed-in users ▾");
    }

    @Test
    void isHiddenWhileThePrimaryUserIsTheOnlyUser() throws Exception {
        CompareWithButton button = button();

        assertThat(fromEdt(button::isVisible)).isFalse();
    }

    @Test
    void itsMenuIsATickPerOtherUser() throws Exception {
        signedIn(harness.add("bob", IdentityRole.PEER, IdentityAuthKind.BEARER));
        Identity carol = signedIn(harness.add("carol", IdentityRole.LOWER, IdentityAuthKind.BEARER));
        harness.registry.update(carol.withCompared(false));
        CompareWithButton button = button();

        List<String> entries = fromEdt(() -> SwingTree.descendants(button.menu()).stream()
                .filter(component -> component.getParent() instanceof JPopupMenu)
                .map(component -> describe((JCheckBoxMenuItem) component)).toList());

        assertThat(entries).containsExactly("bob on", "carol off");
    }

    @Test
    void ticksToggleWhetherEachUserIsCompared() throws Exception {
        Identity bob = signedIn(harness.add("bob", IdentityRole.PEER, IdentityAuthKind.BEARER));
        signedIn(harness.add("carol", IdentityRole.LOWER, IdentityAuthKind.BEARER));
        CompareWithButton button = button();

        onEdt(() -> ticks(button).get(0).doClick());
        onEdt(() -> { });

        assertThat(harness.identity(bob.id()).compared()).isFalse();
        assertThat(fromEdt(button::getText)).isEqualTo("Compare with carol ▾");
    }

    @Test
    void aTickForAUserRemovedMeanwhileReportsTheRefusalInsteadOfThrowing() throws Exception {
        Identity bob = signedIn(harness.add("bob", IdentityRole.PEER, IdentityAuthKind.BEARER));
        CompareWithButton button = button();
        JCheckBoxMenuItem tick = fromEdt(() -> ticks(button).get(0));
        harness.registry.remove(bob.id());

        onEdt(tick::doClick);

        assertThat(errors).hasSize(1);
    }

    @Test
    void usersWithoutCredentialsAreDisabledAndSayWhy() throws Exception {
        harness.add("Peer", IdentityRole.PEER, IdentityAuthKind.BEARER);
        CompareWithButton button = button();

        JCheckBoxMenuItem tick = fromEdt(() -> ticks(button).get(0));
        assertThat(tick.getText()).isEqualTo("Peer " + CredentialLabel.NEEDS_CREDENTIALS);
        assertThat(tick.isEnabled()).isFalse();
    }

    @Test
    void aDisposedButtonStopsFollowingTheRegistry() throws Exception {
        CompareWithButton button = button();

        String before = fromEdt(button::getText);
        onEdt(button::dispose);
        signedIn(harness.add("bob", IdentityRole.PEER, IdentityAuthKind.BEARER));
        onEdt(() -> { });

        assertThat(fromEdt(button::getText)).isEqualTo(before);
    }

    private CompareWithButton button() throws Exception {
        IdentityCommands commands = new IdentityCommands(harness.services,
                error -> Optional.ofNullable(error).ifPresent(errors::add), selected -> { });
        return fromEdt(() -> new CompareWithButton(harness.services, commands));
    }

    private static List<JCheckBoxMenuItem> ticks(CompareWithButton button) {
        return SwingTree.descendants(button.menu()).stream().filter(JCheckBoxMenuItem.class::isInstance)
                .map(JCheckBoxMenuItem.class::cast).toList();
    }

    private static String describe(JCheckBoxMenuItem tick) {
        return tick.getText() + (tick.isSelected() ? " on" : " off");
    }

    private Identity signedIn(Identity identity) {
        harness.registry.setCredential(identity.id(), new BearerTokenAuthStrategy(identity.name() + "-token"));
        return identity;
    }
}
