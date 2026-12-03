package com.mcpscanner.ui;

import com.mcpscanner.auth.oauth.OAuthUrlValidator;
import com.mcpscanner.auth.oauth.safety.FetchPurpose;
import com.mcpscanner.auth.oauth.safety.SuspiciousDestinationGate.Reason;
import com.mcpscanner.ui.widgets.dialog.ShellProbe;
import org.junit.jupiter.api.Test;

import java.net.URI;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class OAuthDestinationDialogTest {

    static final Reason PLAIN_HTTP = new Reason(URI.create("http://10.0.0.5:9000/.well-known/oauth-authorization-server"),
            "10.0.0.5", List.of(OAuthUrlValidator.CLASSIFICATION_PRIVATE,
                    OAuthUrlValidator.CLASSIFICATION_PLAIN_HTTP_NON_LOOPBACK),
            FetchPurpose.of("Authorization server metadata", URI.create("https://mcp.example/mcp"),
                    URI.create("https://mcp.example/.well-known/oauth-protected-resource")), "flagged");

    @Test
    void showsTheUrlWhyItIsFlaggedAndWhoReferencedIt() throws Exception {
        ShellProbe<Boolean> probe = ShellProbe.of(() -> OAuthDestinationDialog.shell(PLAIN_HTTP));

        assertThat(probe.title()).isEqualTo("Fetch this OAuth URL?");
        assertThat(probe.text()).containsSubsequence(OAuthDestinationDialog.SENTENCE, "URL",
                "http://10.0.0.5:9000/.well-known/oauth-authorization-server", "Purpose",
                "Authorization server metadata", "Resolves to", "10.0.0.5", "Why flagged",
                "Private network address, Plain HTTP", "Referenced by",
                "https://mcp.example/.well-known/oauth-protected-resource");
        assertThat(probe.warnings()).containsExactly(OAuthDestinationDialog.PLAIN_HTTP_WARNING);
    }

    @Test
    void dontFetchIsTheEnterActionAndOnlyFetchAnywayApproves() throws Exception {
        ShellProbe<Boolean> probe = ShellProbe.of(() -> OAuthDestinationDialog.shell(PLAIN_HTTP));

        assertThat(probe.buttons()).containsExactly("Don't fetch", "Fetch anyway");
        assertThat(probe.enterButton()).isEqualTo("Don't fetch");
        assertThat(probe.click("Don't fetch")).isFalse();
        assertThat(probe.click("Fetch anyway")).isTrue();
    }

    @Test
    void aLoopbackUrlWithoutPlainHttpHasNoWarningOrOptionalFacts() throws Exception {
        Reason loopback = new Reason(URI.create("https://127.0.0.1/x"), null,
                List.of(OAuthUrlValidator.CLASSIFICATION_LOOPBACK), FetchPurpose.of("Token endpoint", null), "m");
        ShellProbe<Boolean> probe = ShellProbe.of(() -> OAuthDestinationDialog.shell(loopback));

        assertThat(probe.warnings()).isEmpty();
        assertThat(probe.text()).contains("Loopback address").doesNotContain("Resolves to", "Referenced by");
    }

    @Test
    void anUnknownClassificationIsShownAsIs() {
        assertThat(OAuthDestinationDialog.whyFlagged(List.of("something-new"))).isEqualTo("something-new");
    }
}
