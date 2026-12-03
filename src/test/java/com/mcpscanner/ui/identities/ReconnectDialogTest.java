package com.mcpscanner.ui.identities;

import com.mcpscanner.ui.widgets.dialog.ShellProbe;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class ReconnectDialogTest {

    @Test
    void asksToReconnectAsTheChosenUserAndSaysThePreviousUserStays() throws Exception {
        ShellProbe<Boolean> probe = ShellProbe.of(() -> ReconnectDialog.shell("bob", "alice"));

        assertThat(probe.title()).isEqualTo("Reconnect as bob?");
        assertThat(probe.text()).containsSubsequence("Reconnect as bob?",
                "The scanner session will be restarted as bob.",
                "alice becomes a compared user, replayed like any other ticked user.");
    }

    @Test
    void reconnectingTheSameUserDoesNotSayTheyStayInIdentities() throws Exception {
        ShellProbe<Boolean> probe = ShellProbe.of(() -> ReconnectDialog.shell("alice", "alice"));

        assertThat(probe.text()).doesNotContain("becomes a compared user");
    }

    @Test
    void cancelAndReconnectReportTheChoiceAndEnterReconnects() throws Exception {
        ShellProbe<Boolean> probe = ShellProbe.of(() -> ReconnectDialog.shell("bob", "alice"));

        assertThat(probe.buttons()).containsExactly("Cancel", "Reconnect");
        assertThat(probe.enterButton()).isEqualTo("Reconnect");
        assertThat(probe.click("Cancel")).isFalse();
        assertThat(probe.click("Reconnect")).isTrue();
    }
}
