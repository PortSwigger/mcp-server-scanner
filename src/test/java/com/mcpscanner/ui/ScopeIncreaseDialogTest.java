package com.mcpscanner.ui;

import com.mcpscanner.ui.widgets.dialog.ShellProbe;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class ScopeIncreaseDialogTest {

    private static final ScopeRequest REQUEST = new ScopeRequest(Set.of("documents:write", "admin:users"),
            URI.create("https://auth.example"), URI.create("https://mcp.example/mcp"), "mcp-scanner-4f2a91");

    @Test
    void showsExactlyTheScopesAndWhoAsksForThem() throws Exception {
        ShellProbe<Boolean> probe = ShellProbe.of(() -> ScopeIncreaseDialog.shell(REQUEST));

        assertThat(probe.title()).isEqualTo("Approve more OAuth scopes?");
        assertThat(probe.text()).containsSubsequence("The server asked for 2 scopes your token does not have.",
                "Issuer", "https://auth.example", "Resource", "https://mcp.example/mcp", "Client",
                "mcp-scanner-4f2a91", ScopeIncreaseDialog.NOTE);
        assertThat(probe.tableRows()).containsExactly(List.of("Scopes requested"), List.of("admin:users"),
                List.of("documents:write"));
        assertThat(probe.rendersHtmlLiterally()).isTrue();
    }

    @Test
    void approvingOpensTheBrowserAndDecliningDenies() throws Exception {
        ShellProbe<Boolean> probe = ShellProbe.of(() -> ScopeIncreaseDialog.shell(REQUEST));

        assertThat(probe.buttons()).containsExactly("Decline", "Open browser to approve");
        assertThat(probe.enterButton()).isEqualTo("Open browser to approve");
        assertThat(probe.click("Open browser to approve")).isTrue();
        assertThat(probe.click("Decline")).isFalse();
    }

    @Test
    void oneScopeIsWordedInTheSingular() {
        assertThat(ScopeIncreaseDialog.sentence(1)).isEqualTo("The server asked for 1 scope your token does not "
                + "have. Approving opens your browser to authorise it.");
    }
}
