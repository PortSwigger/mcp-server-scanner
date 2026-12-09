package com.mcpscanner.ui;

import com.mcpscanner.ui.widgets.dialog.ShellProbe;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class BurpNetworkingDialogTest {

    @Test
    void explainsWhyAndWhatTurningItOffCostsAndUndoes() throws Exception {
        ShellProbe<Boolean> probe = ShellProbe.of(BurpNetworkingDialog::shell);

        assertThat(probe.title()).isEqualTo("Burp can't read this server's replies");
        assertThat(probe.text()).containsSubsequence("text/event-stream",
                "\"Send requests through Burp\" is on.", "If you turn it off", "reconnects now", "What you lose",
                "client TLS certificates and upstream proxy", "To undo", "Turn it back on in Settings.");
        assertThat(probe.warnings()).isEmpty();
    }

    @Test
    void turningOffIsTheEnterActionAndCancelKeepsTheSetting() throws Exception {
        ShellProbe<Boolean> probe = ShellProbe.of(BurpNetworkingDialog::shell);

        assertThat(probe.buttons()).containsExactly("Cancel", "Turn off and reconnect");
        assertThat(probe.enterButton()).isEqualTo("Turn off and reconnect");
        assertThat(probe.click("Turn off and reconnect")).isTrue();
        assertThat(probe.click("Cancel")).isFalse();
    }
}
