package com.mcpscanner.ui;

import com.mcpscanner.config.SignedInConsentSetting;
import com.mcpscanner.testutil.InMemoryPersistedObject;
import com.mcpscanner.testutil.SwingTree;
import org.junit.jupiter.api.Test;

import javax.swing.JCheckBox;
import javax.swing.SwingUtilities;
import javax.swing.text.JTextComponent;

import static org.assertj.core.api.Assertions.assertThat;

class SignedInConsentOptionTest {

    private final SignedInConsentSetting setting = new SignedInConsentSetting(InMemoryPersistedObject.configStore());

    @Test
    void isUntickedByDefault() {
        assertThat(box(new SignedInConsentOption(setting)).isSelected()).isFalse();
    }

    @Test
    void tickingItOptsTheProjectIn() {
        box(new SignedInConsentOption(setting)).doClick();

        assertThat(setting.optedIn()).isTrue();
    }

    @Test
    void showsTheSavedChoice() {
        setting.optIn(true);

        assertThat(box(new SignedInConsentOption(setting)).isSelected()).isTrue();
    }

    @Test
    void followsAChoiceMadeElsewhere() throws Exception {
        SignedInConsentOption option = new SignedInConsentOption(setting);

        setting.optIn(true);
        SwingUtilities.invokeAndWait(() -> { });

        assertThat(box(option).isSelected()).isTrue();
    }

    @Test
    void twoOptionsOnTheSameSettingStayInStep() throws Exception {
        SignedInConsentOption first = new SignedInConsentOption(setting);
        SignedInConsentOption second = new SignedInConsentOption(setting);

        SwingUtilities.invokeAndWait(() -> box(first).doClick());
        SwingUtilities.invokeAndWait(() -> { });

        assertThat(box(second).isSelected()).isTrue();
        assertThat(setting.optedIn()).isTrue();
    }

    @Test
    void saysItAppliesToThisProjectOnly() {
        assertThat(hint(new SignedInConsentOption(setting))).contains("This project only");
    }

    @Test
    void explainsWhatTheTestDoesWithTheUsersAccount() {
        String hint = hint(new SignedInConsentOption(setting));

        assertThat(hint).contains("uses your sign-in")
                .contains("token in your name, then revokes it")
                .contains("registers and deletes probe OAuth clients")
                .contains("don't approve it");
    }

    @Test
    void explainsWhichAuthorizationServersGetTheSignIn() {
        assertThat(hint(new SignedInConsentOption(setting))).contains("only at an authorization server on the MCP "
                + "server's own host, or one you signed in to at Connect or approved here");
    }

    @Test
    void listsTheApprovedAuthorizationServers() throws Exception {
        setting.approvals().approve("login.example.com");

        assertThat(approvalRow(new SignedInConsentOption(setting)).approvedText())
                .isEqualTo("Approved sign-in servers: login.example.com");
    }

    @Test
    void offersNoApprovalUntilAScanAsksForOne() {
        assertThat(approvalRow(new SignedInConsentOption(setting)).approveButton().isVisible()).isFalse();
    }

    @Test
    void offersToApproveTheHostAScanWasRefused() throws Exception {
        SignedInConsentOption option = new SignedInConsentOption(setting);

        setting.approvals().refused("idp.example.net");
        SwingUtilities.invokeAndWait(() -> { });

        assertThat(approvalRow(option).approveButton().isVisible()).isTrue();
        assertThat(approvalRow(option).approveButton().getText()).isEqualTo("Approve idp.example.net…");
    }

    @Test
    void approvesTheHostOnlyWhenTheTesterConfirmsIt() throws Exception {
        setting.approvals().refused("idp.example.net");
        SignInServerApprovalRow declined = new SignInServerApprovalRow(setting.approvals(), host -> false);
        SwingUtilities.invokeAndWait(() -> declined.approveButton().doClick());
        assertThat(setting.approvals().approved()).isEmpty();

        SignInServerApprovalRow confirmed = new SignInServerApprovalRow(setting.approvals(), host -> true);
        SwingUtilities.invokeAndWait(() -> confirmed.approveButton().doClick());
        assertThat(setting.approvals().approved()).containsExactly("idp.example.net");
    }

    private static SignInServerApprovalRow approvalRow(SignedInConsentOption option) {
        return SwingTree.descendants(option).stream().filter(SignInServerApprovalRow.class::isInstance)
                .map(SignInServerApprovalRow.class::cast).findFirst().orElseThrow();
    }

    private static JCheckBox box(SignedInConsentOption option) {
        return SwingTree.descendants(option).stream().filter(JCheckBox.class::isInstance).map(JCheckBox.class::cast)
                .filter(box -> box.getText().equals(SignedInConsentOption.LABEL)).findFirst().orElseThrow();
    }

    private static String hint(SignedInConsentOption option) {
        return SwingTree.descendants(option).stream().filter(JTextComponent.class::isInstance)
                .map(component -> ((JTextComponent) component).getText()).reduce("", String::concat);
    }
}
