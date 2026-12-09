package com.mcpscanner.ui;

import com.mcpscanner.ui.widgets.dialog.ShellProbe;
import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class SignInServerApprovalDialogTest {

    @Test
    void namesTheHostAndWhatApprovingItLetsTheCheckDo() throws Exception {
        ShellProbe<Boolean> probe = ShellProbe.of(() -> SignInServerApprovalDialog.shell("idp.example.net"));

        assertThat(probe.title()).isEqualTo("Use your sign-in at idp.example.net?");
        assertThat(probe.text()).containsSubsequence("idp.example.net", "not on the MCP server's own host",
                "Burp's cookie jar", "token in your name", "revokes it", "This project only");
    }

    @Test
    void cancellingIsTheEnterActionAndOnlyApproveApproves() throws Exception {
        ShellProbe<Boolean> probe = ShellProbe.of(() -> SignInServerApprovalDialog.shell("idp.example.net"));

        assertThat(probe.buttons()).containsExactly("Approve idp.example.net", "Cancel");
        assertThat(probe.enterButton()).isEqualTo("Cancel");
        assertThat(probe.click("Approve idp.example.net")).isTrue();
        assertThat(probe.click("Cancel")).isFalse();
    }
}
