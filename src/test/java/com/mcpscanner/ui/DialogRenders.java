package com.mcpscanner.ui;

import com.fasterxml.jackson.databind.node.TextNode;
import com.formdev.flatlaf.FlatDarkLaf;
import com.formdev.flatlaf.FlatLightLaf;
import com.mcpscanner.access.mining.MiningCall;
import com.mcpscanner.access.mining.WriteBatch;
import com.mcpscanner.auth.oauth.OAuthUrlValidator;
import com.mcpscanner.auth.oauth.safety.FetchPurpose;
import com.mcpscanner.auth.oauth.safety.SuspiciousDestinationGate.Reason;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.mcp.ToolAnnotations;
import com.mcpscanner.scan.MinedArguments;
import com.mcpscanner.scan.ToolCallEstimate;
import com.mcpscanner.testutil.MontoyaTestFactory;
import com.mcpscanner.testutil.OffscreenRender;
import com.mcpscanner.ui.access.AccessDialogScenes;
import com.mcpscanner.ui.completion.CompletionDialogScenes;
import com.mcpscanner.ui.identities.IdentityDialogScenes;
import com.mcpscanner.ui.widgets.dialog.DialogShell;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import javax.swing.JPanel;
import javax.swing.LookAndFeel;
import javax.swing.UIManager;
import java.awt.Dimension;
import java.net.URI;
import java.nio.file.Path;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static com.mcpscanner.ui.widgets.dialog.ShellProbe.onEdt;
import static org.assertj.core.api.Assertions.assertThat;

@Tag("ui-render")
class DialogRenders {

    private static final Path OUTPUT = Path.of(System.getProperty("uiRenders.dir", "build/ui-renders"))
            .resolve("dialogs");
    private static final ToolAnnotations DESTRUCTIVE = new ToolAnnotations(null, false, true, null, null);
    private static final McpToolDefinition DELETE_NOTE = new McpToolDefinition("delete_note", "",
            "{\"type\":\"object\",\"properties\":{\"note_id\":{\"type\":\"string\",\"default\":\"n-1007\"}}}",
            List.of(), DESTRUCTIVE);
    private static final List<McpToolDefinition> WRITES = List.of(DELETE_NOTE,
            new McpToolDefinition("delete_user", "", "{}", List.of(), DESTRUCTIVE),
            new McpToolDefinition("delete_project", "", "{}"));

    private LookAndFeel original;

    @BeforeEach
    void setUp() {
        MontoyaTestFactory.install();
        original = UIManager.getLookAndFeel();
    }

    @AfterEach
    void restore() throws Exception {
        onEdt(() -> {
            UIManager.setLookAndFeel(original);
            return null;
        });
    }

    static Stream<Arguments> renders() {
        return Stream.of(false, true).flatMap(dark -> scenes().keySet().stream()
                .map(name -> Arguments.of(dark, name)));
    }

    @ParameterizedTest(name = "dialog {1}, dark={0}")
    @MethodSource("renders")
    void rendersTheDialog(boolean dark, String name) throws Exception {
        Path file = OUTPUT.resolve(name + "-" + (dark ? "dark" : "light") + ".png");
        assertThat(onEdt(() -> {
            UIManager.setLookAndFeel(dark ? new FlatDarkLaf() : new FlatLightLaf());
            JPanel panel = scenes().get(name).get().panel(answer -> { });
            if (name.equals("ask-values")) {
                CompletionDialogScenes.askOnce(panel);
            }
            panel.addNotify();
            Dimension size = panel.getPreferredSize();
            return OffscreenRender.write(panel, size.width, size.height, file);
        })).exists();
    }

    private static Map<String, Supplier<DialogShell<?>>> scenes() {
        Map<String, Supplier<DialogShell<?>>> scenes = new LinkedHashMap<>();
        scenes.put("write-tools-check-access", () -> DestructiveScanConfirmation.shell(
                CheckAccessWriteWording.lines(WRITES)));
        scenes.put("write-tools-scan", () -> DestructiveScanConfirmation.shell(
                ScanWriteWording.lines(WRITES, "The extension's checks",
                        new ToolCallEstimate(Map.of("delete_note", 358)))));
        scenes.put("write-tools-scan-collected", () -> DestructiveScanConfirmation.shell(
                new ScanWriteWording(() -> "The extension's checks").minedLines(List.of(DELETE_NOTE),
                        new MinedArguments(Map.of("delete_note", Set.of("note_id"))), ToolCallEstimate.NONE)));
        scenes.put("collect-writes", () -> DestructiveScanConfirmation.shell(MiningWriteLines.of(collectBatch())));
        scenes.putAll(AccessDialogScenes.scenes());
        scenes.putAll(CompletionDialogScenes.scenes());
        scenes.put("burp-networking", BurpNetworkingDialog::shell);
        scenes.put("sign-in-server-approval", () -> SignInServerApprovalDialog.shell("login.example.com"));
        scenes.put("scope-increase", () -> ScopeIncreaseDialog.shell(new ScopeRequest(
                Set.of("documents:write", "admin:users"), URI.create("https://auth.example-target.net"),
                URI.create("https://mcp.example-target.net/mcp"), "mcp-scanner-4f2a91")));
        scenes.put("oauth-destination", () -> OAuthDestinationDialog.shell(new Reason(
                URI.create("http://10.0.0.5:9000/.well-known/oauth-authorization-server"), "10.0.0.5",
                List.of(OAuthUrlValidator.CLASSIFICATION_PRIVATE,
                        OAuthUrlValidator.CLASSIFICATION_PLAIN_HTTP_NON_LOOPBACK),
                FetchPurpose.of("Authorization server metadata", URI.create("https://mcp.example-target.net/mcp"),
                        URI.create("https://mcp.example-target.net/.well-known/oauth-protected-resource")),
                "flagged")));
        scenes.putAll(IdentityDialogScenes.scenes());
        return scenes;
    }

    private static WriteBatch collectBatch() {
        McpToolDefinition archive = new McpToolDefinition("archive_document", "", "{}");
        return new WriteBatch(List.of(
                new WriteBatch.UserWrites("alice", List.of(
                        new MiningCall.ToolCall(archive, Map.of("doc_id", TextNode.valueOf("d-alice-0042"))),
                        new MiningCall.ToolCall(DELETE_NOTE, Map.of("note_id", TextNode.valueOf("n-1007"))))),
                new WriteBatch.UserWrites("bob", List.of(
                        new MiningCall.ToolCall(archive, Map.of("doc_id", TextNode.valueOf("d-bob-0042"))),
                        new MiningCall.ToolCall(DELETE_NOTE, Map.of("note_id", TextNode.valueOf("n-2011")))))));
    }
}
