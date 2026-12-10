package com.mcpscanner.ui;

import com.mcpscanner.ExtensionMetadata;
import com.mcpscanner.client.BurpNetworkingSetting;
import com.mcpscanner.config.RedirectMode;
import com.mcpscanner.config.ExtensionConfigStore;
import com.mcpscanner.config.CapKind;
import com.mcpscanner.config.ResourceCap;
import com.mcpscanner.config.SignedInConsentSetting;
import com.mcpscanner.mcp.SsrfProbeSchemes;
import com.mcpscanner.ui.widgets.SwingHtmlGuard;
import com.mcpscanner.ui.widgets.WrapLayout;
import com.mcpscanner.ui.widgets.WrappingText;

import javax.swing.BorderFactory;
import javax.swing.Box;
import javax.swing.BoxLayout;
import javax.swing.JButton;
import javax.swing.JCheckBox;
import javax.swing.JComboBox;
import javax.swing.JComponent;
import javax.swing.JLabel;
import javax.swing.JPanel;
import javax.swing.JTextField;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.FlowLayout;
import java.util.Arrays;
import java.util.EnumMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;
import java.util.stream.Stream;

public final class SettingsPanel extends JPanel {
    private static final String SEND_TO_AUTHENTICATION_LABEL =
            "Handle auth and sessions in Burp tools";
    private static final String SEND_TO_AUTHENTICATION_EXPLANATION =
            "On: requests from Repeater and other tools get current credentials and a live MCP session; Burp's "
                    + "Logger lists them as Extensions entries. Off: they go out as sent, so expired tokens stay expired.";
    private static final String SERVER_PINGS_LABEL = "Answer server pings";
    private static final String SERVER_PINGS_EXPLANATION =
            "On: answers server pings while a reply streams, so servers that wait for the answer go on "
                    + "to reply.";
    static final String PASSIVE_SCAN_LABEL = "Passively scan responses the extension receives";
    private static final String PASSIVE_SCAN_EXPLANATION =
            "Sends every reply the extension receives, up to 256 KB, to Burp's passive scan, so passive checks and "
                    + "extensions such as secret scanners see MCP output too.";
    private static final String BURP_NETWORKING_EXPLANATION =
            "On: MCP requests use Burp's TLS, client certificate and upstream proxy settings; SSE streams "
                    + "always go direct. Turn off for servers that stream replies or wait for a ping answer.";
    private static final Set<String> KEYWORDS = Set.of("MCP", "Redirect", "Proxy", "POST body", "Repeater",
            "Send to", "Authentication", "Limits", "Discovery", "SSE", "Traversal", "Ping", "TLS", "Network",
            "Streaming", "Defaults", "New projects");
    private static final Set<String> SCANNING_KEYWORDS = Set.of("Workers", "Concurrency", "Extension scan",
            "Collect IDs", "OAuth consent", "Sign-in", "Passive", "SSRF", "HTTPS", "HTTP");
    private static final String SSRF_SCHEMES_EXPLANATION =
            "Schemes used by the SSRF address filter bypass check. HTTP and HTTPS each get their own filter probes.";
    private static final String RESOURCE_LIMITS_EXPLANATION =
            "Limits that protect against hostile servers. Raise one if the Logger says it truncated a "
                    + "scan or discovery; leave blank for the default.";
    private static final String COLLECT_IDS_LIMIT_EXPLANATION = " Collect IDs requests per user: 0 means no limit.";
    private static final String EXTENSION_SCAN_WORKERS_EXPLANATION =
            "How many checks extension scans run at once: higher is faster, lower is gentler on the "
                    + "server. A change applies to all running scans when the next scan starts.";
    static final String RESET_SCAN_WARNINGS = ScanWarningsSettings.RESET;
    private static final String BURP_SETTINGS_HINT =
            "Also in Burp: Settings > Extensions > " + ExtensionMetadata.NAME;

    private final ExtensionConfigStore configStore;
    private final SettingsScope scope;
    private final JComboBox<RedirectMode> redirectModeSelector = new JComboBox<>(RedirectMode.values());
    private final JComboBox<SsrfProbeSchemes> ssrfSchemesSelector = new JComboBox<>(SsrfProbeSchemes.values());
    private final WrappingText redirectExplanation = explanation(RedirectMode.METHOD_PRESERVING_SAME_ORIGIN.description());
    private final Map<ResourceCap, ResourceCapField> capFields = new EnumMap<>(ResourceCap.class);
    private final JCheckBox sendToAuthenticationCheckbox = SwingHtmlGuard.literal(new JCheckBox(), SEND_TO_AUTHENTICATION_LABEL);
    private final JCheckBox serverPingsCheckbox = SwingHtmlGuard.literal(new JCheckBox(), SERVER_PINGS_LABEL);
    private final JCheckBox burpNetworkingCheckbox = SwingHtmlGuard.literal(new JCheckBox(), BurpNetworkingSetting.NAME);
    private final JCheckBox passiveScanCheckbox = SwingHtmlGuard.literal(new JCheckBox(), PASSIVE_SCAN_LABEL);
    private final Optional<ScanWarningsSettings> scanWarnings;
    private final UserDefaultsSettings userDefaults;
    private final JButton burpSettingsButton = SwingHtmlGuard.button("Open Burp Settings");
    private final JPanel burpSettingsRow = burpSettingsRow();
    private boolean updatingFromConfig;
    private boolean savingToConfig;

    public SettingsPanel(ExtensionConfigStore configStore) {
        this(configStore, SettingsScope.WITH_SCANNING);
    }

    public SettingsPanel(ExtensionConfigStore configStore, SettingsScope scope) {
        this(configStore, scope, Optional.empty());
    }

    public SettingsPanel(ExtensionConfigStore configStore, SettingsScope scope,
                         Optional<SignedInConsentSetting> signedInConsent) {
        super(new BorderLayout());
        this.configStore = configStore;
        this.scope = scope;
        this.scanWarnings = scope.includesScanning() ? Optional.of(new ScanWarningsSettings(configStore))
                : Optional.empty();
        this.userDefaults = new UserDefaultsSettings(configStore);
        Arrays.stream(ResourceCap.values()).filter(scope::shows)
                .forEach(cap -> capFields.put(cap, new ResourceCapField(cap, configStore, this::whileSaving)));

        JPanel settings = new JPanel();
        settings.setLayout(new BoxLayout(settings, BoxLayout.Y_AXIS));
        settings.setBorder(BorderFactory.createEmptyBorder(12, 12, 12, 12));
        settings.add(redirectRow());
        settings.add(redirectExplanation);
        settings.add(Box.createVerticalStrut(16));
        settings.add(explanation(resourceLimitsExplanation()));
        addCapRows(settings, CapKind.SAFETY_LIMIT);
        settings.add(Box.createVerticalStrut(16));
        addScanThroughput(settings);
        addSsrfSchemes(settings);
        settings.add(checkboxRow(sendToAuthenticationCheckbox));
        settings.add(explanation(SEND_TO_AUTHENTICATION_EXPLANATION));
        settings.add(Box.createVerticalStrut(16));
        settings.add(checkboxRow(serverPingsCheckbox));
        settings.add(explanation(SERVER_PINGS_EXPLANATION));
        settings.add(Box.createVerticalStrut(16));
        settings.add(checkboxRow(burpNetworkingCheckbox));
        settings.add(explanation(BURP_NETWORKING_EXPLANATION));
        settings.add(Box.createVerticalStrut(16));
        addPassiveScan(settings);
        signedInConsent.ifPresent(setting -> addSignedInConsent(settings, setting));
        scanWarnings.ifPresent(warnings -> addScanWarnings(settings, warnings));
        addUserDefaults(settings);
        settings.add(burpSettingsRow);
        add(settings, BorderLayout.NORTH);

        refreshFromConfig();
        redirectModeSelector.addActionListener(event -> {
            explainSelectedRedirectMode();
            if (!updatingFromConfig) {
                whileSaving(() -> configStore.setRedirectMode((RedirectMode) redirectModeSelector.getSelectedItem()));
            }
        });
        ssrfSchemesSelector.addActionListener(event -> {
            if (!updatingFromConfig) {
                whileSaving(() -> configStore.setSsrfProbeSchemes(
                        (SsrfProbeSchemes) ssrfSchemesSelector.getSelectedItem()));
            }
        });
        sendToAuthenticationCheckbox.addActionListener(event -> saveSendToAuthentication());
        serverPingsCheckbox.addActionListener(event -> saveServerPings());
        burpNetworkingCheckbox.addActionListener(event -> saveBurpNetworking());
        passiveScanCheckbox.addActionListener(event -> savePassiveScan());
        configStore.addSettingsChangeListener(() -> {
            if (!savingToConfig) {
                if (SwingUtilities.isEventDispatchThread()) {
                    refreshFromConfig();
                } else {
                    SwingUtilities.invokeLater(this::refreshFromConfig);
                }
            }
        });
    }

    public burp.api.montoya.ui.settings.SettingsPanel asBurpSettingsPanel() {
        return new burp.api.montoya.ui.settings.SettingsPanel() {
            @Override
            public javax.swing.JComponent uiComponent() {
                return SettingsPanel.this;
            }

            @Override
            public Set<String> keywords() {
                return searchKeywords();
            }
        };
    }

    public void offerBurpSettings(Runnable openBurpSettings) {
        burpSettingsButton.addActionListener(event -> openBurpSettings.run());
        burpSettingsRow.setVisible(true);
    }

    private JPanel burpSettingsRow() {
        JPanel row = new JPanel(new BorderLayout(0, 4));
        row.add(explanation(BURP_SETTINGS_HINT), BorderLayout.NORTH);
        JPanel buttonRow = optionRow();
        buttonRow.add(burpSettingsButton);
        row.add(buttonRow, BorderLayout.CENTER);
        row.setAlignmentX(LEFT_ALIGNMENT);
        row.setVisible(false);
        return row;
    }

    static WrappingText explanation(String text) {
        WrappingText explanation = new WrappingText(text).muted();
        explanation.setAlignmentX(LEFT_ALIGNMENT);
        return explanation;
    }

    private static JPanel optionRow() {
        JPanel row = new JPanel(new WrapLayout(FlowLayout.LEADING, 0, 4));
        row.setAlignmentX(LEFT_ALIGNMENT);
        return row;
    }

    private JPanel redirectRow() {
        return labelAbove("Follow MCP redirects", redirectModeSelector);
    }

    private Set<String> searchKeywords() {
        return scope.includesScanning()
                ? Stream.concat(KEYWORDS.stream(), SCANNING_KEYWORDS.stream()).collect(Collectors.toSet())
                : KEYWORDS;
    }

    private String resourceLimitsExplanation() {
        return scope.includesScanning() ? RESOURCE_LIMITS_EXPLANATION + COLLECT_IDS_LIMIT_EXPLANATION
                : RESOURCE_LIMITS_EXPLANATION;
    }

    private void addScanThroughput(JPanel settings) {
        if (scope.includesScanning()) {
            addCapRows(settings, CapKind.SCAN_THROUGHPUT);
            settings.add(explanation(EXTENSION_SCAN_WORKERS_EXPLANATION));
            settings.add(Box.createVerticalStrut(16));
        }
    }

    private void addSsrfSchemes(JPanel settings) {
        if (scope.includesScanning()) {
            settings.add(labelAbove("SSRF probe schemes", ssrfSchemesSelector));
            settings.add(explanation(SSRF_SCHEMES_EXPLANATION));
            settings.add(Box.createVerticalStrut(16));
        }
    }

    private void addPassiveScan(JPanel settings) {
        if (scope.includesScanning()) {
            settings.add(checkboxRow(passiveScanCheckbox));
            settings.add(explanation(PASSIVE_SCAN_EXPLANATION));
            settings.add(Box.createVerticalStrut(16));
        }
    }

    private void addCapRows(JPanel settings, CapKind kind) {
        ResourceCap.ofKind(kind).stream().filter(capFields::containsKey)
                .forEach(cap -> addCapRow(settings, capFields.get(cap)));
    }

    private static void addCapRow(JPanel settings, ResourceCapField capField) {
        settings.add(Box.createVerticalStrut(8));
        settings.add(labelAbove(capField.cap().label(), capField.field()));
        capField.status().setAlignmentX(LEFT_ALIGNMENT);
        settings.add(capField.status());
    }

    private static JPanel labelAbove(String label, JComponent input) {
        JPanel row = new JPanel(new BorderLayout(0, 4));
        row.add(SwingHtmlGuard.label(label), BorderLayout.NORTH);
        JPanel inputRow = new JPanel(new FlowLayout(FlowLayout.LEADING, 0, 0));
        inputRow.add(input);
        row.add(inputRow, BorderLayout.CENTER);
        row.setAlignmentX(LEFT_ALIGNMENT);
        return row;
    }

    private static void addSignedInConsent(JPanel settings, SignedInConsentSetting setting) {
        settings.add(new SignedInConsentOption(setting));
        settings.add(Box.createVerticalStrut(16));
    }

    private static void addScanWarnings(JPanel settings, ScanWarningsSettings warnings) {
        settings.add(labelAbove(ScanWarningsSettings.LABEL, warnings.resetButton()));
        settings.add(explanation(ScanWarningsSettings.EXPLANATION));
        warnings.status().setAlignmentX(LEFT_ALIGNMENT);
        settings.add(warnings.status());
        settings.add(Box.createVerticalStrut(16));
    }

    private void addUserDefaults(JPanel settings) {
        JPanel buttons = optionRow();
        buttons.add(userDefaults.saveButton());
        buttons.add(Box.createHorizontalStrut(8));
        buttons.add(userDefaults.resetButton());
        settings.add(labelAbove(UserDefaultsSettings.LABEL, buttons));
        settings.add(explanation(userDefaults.explanation()));
        userDefaults.status().setAlignmentX(LEFT_ALIGNMENT);
        settings.add(userDefaults.status());
        settings.add(Box.createVerticalStrut(16));
    }

    private void explainSelectedRedirectMode() {
        redirectExplanation.setText(((RedirectMode) redirectModeSelector.getSelectedItem()).description());
    }

    static JPanel checkboxRow(JCheckBox checkbox) {
        JPanel row = optionRow();
        row.add(checkbox);
        return row;
    }

    private void saveSendToAuthentication() {
        if (updatingFromConfig) return;
        whileSaving(() -> configStore.setHandleSendToAuthentication(sendToAuthenticationCheckbox.isSelected()));
    }

    private void saveServerPings() {
        if (updatingFromConfig) return;
        whileSaving(() -> configStore.setAnswerServerPings(serverPingsCheckbox.isSelected()));
    }

    private void saveBurpNetworking() {
        if (updatingFromConfig) return;
        whileSaving(() -> configStore.setUseBurpNetworking(burpNetworkingCheckbox.isSelected()));
    }

    private void savePassiveScan() {
        if (updatingFromConfig) return;
        whileSaving(() -> configStore.setPassivelyScanReceived(passiveScanCheckbox.isSelected()));
    }

    private void whileSaving(Runnable save) {
        savingToConfig = true;
        try {
            save.run();
        } finally {
            savingToConfig = false;
        }
    }

    private void refreshFromConfig() {
        updatingFromConfig = true;
        try {
            RedirectMode mode = configStore.redirectMode();
            if (redirectModeSelector.getSelectedItem() != mode) {
                redirectModeSelector.setSelectedItem(mode);
            }
            explainSelectedRedirectMode();
            SsrfProbeSchemes schemes = configStore.ssrfProbeSchemes();
            if (ssrfSchemesSelector.getSelectedItem() != schemes) {
                ssrfSchemesSelector.setSelectedItem(schemes);
            }
            capFields.values().forEach(ResourceCapField::refresh);
            sendToAuthenticationCheckbox.setSelected(configStore.handleSendToAuthentication());
            serverPingsCheckbox.setSelected(configStore.answerServerPings());
            burpNetworkingCheckbox.setSelected(configStore.useBurpNetworking());
            passiveScanCheckbox.setSelected(configStore.passivelyScanReceived());
        } finally {
            updatingFromConfig = false;
        }
    }

    JComboBox<RedirectMode> redirectModeSelectorForTest() {
        return redirectModeSelector;
    }

    JComboBox<SsrfProbeSchemes> ssrfSchemesSelectorForTest() {
        return ssrfSchemesSelector;
    }

    String redirectExplanationForTest() {
        return redirectExplanation.getText();
    }

    JTextField capFieldForTest(ResourceCap cap) {
        return capFields.get(cap).field();
    }

    JLabel capStatusForTest(ResourceCap cap) {
        return capFields.get(cap).status();
    }

    JCheckBox sendToAuthenticationCheckboxForTest() {
        return sendToAuthenticationCheckbox;
    }

    JCheckBox serverPingsCheckboxForTest() {
        return serverPingsCheckbox;
    }

    JButton resetScanWarningsButtonForTest() {
        return scanWarnings.orElseThrow().resetButton();
    }

    JButton saveUserDefaultsButtonForTest() {
        return userDefaults.saveButton();
    }

    JButton resetUserDefaultsButtonForTest() {
        return userDefaults.resetButton();
    }

    String userDefaultsExplanationForTest() {
        return userDefaults.explanation();
    }

    JLabel userDefaultsStatusForTest() {
        return userDefaults.status();
    }

    JLabel scanWarningsStatusForTest() {
        return scanWarnings.orElseThrow().status();
    }

    JCheckBox passiveScanCheckboxForTest() {
        return passiveScanCheckbox;
    }

    JCheckBox burpNetworkingCheckboxForTest() {
        return burpNetworkingCheckbox;
    }

    String burpNetworkingExplanationForTest() {
        return BURP_NETWORKING_EXPLANATION;
    }

    JButton burpSettingsButtonForTest() {
        return burpSettingsButton;
    }

    JPanel burpSettingsRowForTest() {
        return burpSettingsRow;
    }

    String burpSettingsHintForTest() {
        return BURP_SETTINGS_HINT;
    }

    String sendToAuthenticationExplanationForTest() {
        return SEND_TO_AUTHENTICATION_EXPLANATION;
    }
}
