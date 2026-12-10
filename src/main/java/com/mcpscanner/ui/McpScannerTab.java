package com.mcpscanner.ui;

import com.mcpscanner.auth.AuthStrategy;
import com.mcpscanner.client.McpClientManager;
import com.mcpscanner.client.TransportType;
import com.mcpscanner.config.ExtensionConfigStore;
import com.mcpscanner.identity.ConnectedIdentity;
import com.mcpscanner.identity.IdentityRole;
import com.mcpscanner.identity.MinedValueOriginGuard;
import com.mcpscanner.identity.credentials.CredentialOriginGuard;
import com.mcpscanner.identity.credentials.CredentialsCleared;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.scan.MinedArguments;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.scan.McpRepeaterRequestFactory;
import com.mcpscanner.scan.ScanSession;
import com.mcpscanner.scan.request.RequestGenerator;
import com.mcpscanner.access.WriteReplayApproval;
import com.mcpscanner.ui.access.AccessApprovals;
import com.mcpscanner.ui.access.AccessPanel;
import com.mcpscanner.ui.access.AccessServices;
import com.mcpscanner.ui.access.IdentityShortcuts;
import com.mcpscanner.ui.completion.ValueCompletion;
import com.mcpscanner.ui.connect.PrimaryUserAuthSource;
import com.mcpscanner.identity.credentials.CredentialNeed;
import com.mcpscanner.ui.identities.CredentialPrompt;
import com.mcpscanner.ui.identities.IdentityConnection;
import com.mcpscanner.ui.connect.ConnectAttemptFactory;
import com.mcpscanner.ui.connect.ConnectCoordinator;
import com.mcpscanner.ui.connect.ConnectionAttemptResult;
import com.mcpscanner.ui.connect.ConnectionFailureHandler;
import com.mcpscanner.ui.scans.ScansPanel;
import com.mcpscanner.ui.scans.ScansServices;
import com.mcpscanner.ui.sendto.LiveSendToShortcuts;
import com.mcpscanner.ui.sendto.SendToDestination;
import com.mcpscanner.ui.sendto.SendAllMenu;
import com.mcpscanner.ui.sendto.SendAllPrompt;
import com.mcpscanner.ui.sendto.SendToMenu;
import com.mcpscanner.ui.sendto.SendToShortcuts;
import com.mcpscanner.ui.serverinfo.ServerCardSource;
import com.mcpscanner.ui.state.ConnectAttempt;
import com.mcpscanner.ui.state.ConnectionStatus;
import com.mcpscanner.ui.state.UiAction;
import com.mcpscanner.ui.state.UiConnectionState;
import com.mcpscanner.ui.state.UiSideEffect;
import com.mcpscanner.ui.state.UiStateReducer;
import com.mcpscanner.ui.widgets.CopyableSecret;
import com.mcpscanner.ui.widgets.OneShotTasks;
import com.mcpscanner.ui.widgets.ScrollableForm;
import com.mcpscanner.ui.widgets.SideDrawer;
import com.mcpscanner.ui.widgets.TitledPanel;

import javax.swing.JComponent;
import javax.swing.JPanel;
import javax.swing.SwingUtilities;
import java.awt.BorderLayout;
import java.awt.Component;
import java.awt.KeyboardFocusManager;
import java.awt.Toolkit;
import java.awt.datatransfer.Clipboard;
import java.awt.event.FocusAdapter;
import java.awt.event.FocusEvent;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.time.Clock;

public class McpScannerTab extends JPanel {

    static final String CHECKS_SECTION = "Checks";
    static final String USERS_SECTION = "Users";
    static final String CLIENT_SECTION = "Client";
    static final String REQUESTS_SECTION = "Requests";
    static final String LOG_SECTION = "Log";
    static final String SETTINGS_SECTION = "Settings";
    static final String DISCONNECTING = "Disconnecting…";

    private final OneShotTasks backgroundTasks = new OneShotTasks("mcp-ui-task");
    private final McpScannerTabDependencies deps;
    private final McpClientManager clientManager;
    private final ExtensionConfigStore configStore;
    private final McpEventLog eventLog;
    private final ServerConfigPanel serverConfigPanel;
    private final UiStateReducer reducer = new UiStateReducer();
    private final ConnectionFailureHandler connectionFailures =
            new ConnectionFailureHandler(SwingUtilities::invokeLater, this::onAuthTerminallyFailed);
    private final ConnectCoordinator connectCoordinator;
    private final PrimaryUserAuthSource connectAuth;
    private final ConnectAttemptFactory attemptFactory;
    private final ConnectionDescriber describer;
    private final AuthDiscoveryReports authDiscoveryReports;
    private final CredentialOriginGuard credentialOrigin;
    private final MinedValueOriginGuard minedValueOrigin;
    private final Optional<ScanSection> scanSection;
    private final ScanFeature scanFeature;

    private final ConnectionHeader header = new ConnectionHeader();
    private final InventoryPanels inventory;
    private final InventoryTabs inventoryTabs = new InventoryTabs();
    private final AuthenticationOverview authenticationOverview;
    private final CredentialPromptPresenter credentialNeeds = new CredentialPromptPresenter();
    private final CredentialPrompt credentialPrompt;
    private final LoggerPanel loggerPanel;
    private final SettingsPanel settingsPanel;
    private final OAuthClientSection oauthClient;
    private final UsersView identities;
    private final SideDrawer drawer;
    private final ConnectionStateRenderer renderer;
    private final PendingReconnect pendingReconnect = new PendingReconnect(this::isDisconnected, this::requestConnect);
    private final DisconnectGate disconnects = new DisconnectGate(this::refreshAfterDisconnect);

    private final Consumer<McpEventLog.LogEntry> errorAlert = this::alertOnError;
    private final Runnable externalDisconnect = () -> SwingUtilities.invokeLater(this::onExternalDisconnect);
    private final Runnable stopGrantFieldsFollowingPrimary;

    private List<SendToDestination> sendToDestinations = List.of();
    private Optional<AccessPanel> accessPanel = Optional.empty();
    private Optional<ScansPanel> scansPanel = Optional.empty();
    private Supplier<SendToShortcuts> sendToShortcuts = SendToShortcuts::defaults;
    private UiConnectionState state = UiConnectionState.disconnected();
    private AuthStrategy connectionAuth;

    public McpScannerTab(McpScannerTabDependencies deps) {
        super(new BorderLayout());
        this.deps = Objects.requireNonNull(deps);
        this.clientManager = deps.clientManager();
        this.configStore = deps.configStore();
        this.eventLog = deps.eventLog();
        this.serverConfigPanel = deps.serverConfigPanel();
        this.inventory = new InventoryPanels(deps.inventoryTicks());
        this.credentialOrigin = CredentialOriginGuard.watching(deps.identities().registry(), eventLog,
                configStore::endpoint);
        this.minedValueOrigin = MinedValueOriginGuard.watching(deps.identities().registry(), eventLog,
                configStore::endpoint);
        this.connectCoordinator = new ConnectCoordinator(serverConfigPanel.oauthConfig(), clientManager, eventLog,
                deps.optionalGrants());
        this.describer = new ConnectionDescriber(serverConfigPanel.oauthConfig(), clientManager::scannerSession);
        this.authDiscoveryReports = new AuthDiscoveryReports(serverConfigPanel.oauthConfig()::lastDiscoveryFor);
        this.oauthClient = new OAuthClientSection(serverConfigPanel, this::requestDisconnect);
        this.identities = new UsersView(deps.identities(),
                IdentityConnection.of(this::isConnected, this::isConnecting, this::reconnectAs,
                        this::connectedIdentity), deps.dialogOwner(), this, eventLog::warn, serverConfigPanel, this::openUsers,
                this::openOAuthClient, deps.usersMode());
        this.stopGrantFieldsFollowingPrimary = GrantFieldsFollowPrimary.watch(deps.identities().registry(),
                serverConfigPanel.grantForms());
        this.connectAuth = new PrimaryUserAuthSource(new ServerConfigAuthSource(serverConfigPanel),
                identities.primaryCredentials());
        this.credentialPrompt = identities.credentialPrompt(new PromptActions());
        this.attemptFactory = new ConnectAttemptFactory(connectAuth);
        this.scanSection = deps.scanServices().map(services -> new ScanSection(deps, services, inventory, this,
                identities.chip(), backgroundTasks, new ScanHost()));
        this.scanFeature = scanSection.<ScanFeature>map(section -> section)
                .orElseGet(() -> new ScanUnavailable(backgroundTasks, deps.logging()::logToError));
        this.authenticationOverview = createAuthenticationOverview();
        this.loggerPanel = new LoggerPanel(eventLog);
        this.settingsPanel = new SettingsPanel(configStore, deps.settingsScope(), deps.signedInConsent());
        this.drawer = new SideDrawer(inventoryTabs);
        this.renderer = new ConnectionStateRenderer(new ConnectionStateRenderer.Views(header, scanFeature.view(),
                serverConfigPanel, inventory, inventoryTabs, oauthClient), new RenderHost());
        assemble();
    }

    private AuthenticationOverview createAuthenticationOverview() {
        TokenRenewal renewal = new TokenRenewal(backgroundTasks,
                new TokenRenewalStatusReporter(eventLog, this::overlayStatus));
        Supplier<Clipboard> clipboard = () -> Toolkit.getDefaultToolkit().getSystemClipboard();
        return new AuthenticationOverview(Clock.systemDefaultZone(), new AccessTokenView(renewal, clipboard),
                new CopyableSecret("refresh token", clipboard), new ClientManagementView(clipboard));
    }

    public void shutdown() {
        deps.burpNetworkingPrompt().withdraw();
        scanFeature.cancelRunningScans();
        serverConfigPanel.shutdown();
        eventLog.unsubscribe(errorAlert);
        clientManager.removeDisconnectListener(externalDisconnect);
        loggerPanel.dispose();
        scanFeature.shutdown();
        identities.shutdown();
        stopGrantFieldsFollowingPrimary.run();
        accessPanel.ifPresent(AccessPanel::dispose);
        scansPanel.ifPresent(ScansPanel::dispose);
        backgroundTasks.shutdown();
    }

    public void setBurpSettingsOpener(Runnable openBurpSettings) {
        settingsPanel.offerBurpSettings(openBurpSettings);
    }

    public void setServerCardSource(ServerCardSource source) {
        inventory.serverInfo().useServerCards(source);
    }

    public void setSendToDestinations(List<SendToDestination> destinations) {
        this.sendToDestinations = List.copyOf(destinations);
    }

    public Optional<WriteReplayApproval> writeReplayApproval() {
        return deps.scanServices().map(services ->
                writeReplayApproval(new DestructiveScanGate(configStore, services.destructiveScanPrompt())));
    }

    private WriteReplayApproval writeReplayApproval(DestructiveScanGate writeReplays) {
        return new WriteReplayApproval() {
            @Override
            public boolean approve(List<McpToolDefinition> tools) {
                return approve(tools, MinedArguments.NONE);
            }

            @Override
            public boolean approve(List<McpToolDefinition> tools, MinedArguments mined) {
                return writeReplays.confirm(McpScannerTab.this, tools, activeEndpoint(), mined);
            }
        };
    }

    public AccessPanel installAccess(AccessServices access) {
        ScanSection scans = scanSection.orElseThrow(McpScannerTab::professionalOnly);
        DestructiveScanPrompt prompt = scanServices().destructiveScanPrompt();
        scans.onWritesConfirmed(access.confirmations()::confirm);
        AccessPanel panel = new AccessPanel(access, new AccessApprovals(
                writeReplayApproval(DestructiveScanGate.forCheckAccess(configStore, prompt)),
                new MiningWriteConfirmation(prompt::askLines, this)),
                this::repeater, eventLog::error, backgroundTasks);
        scans.gateLaunches(panel.mineFirst());
        panel.setIdentityShortcuts(new IdentitySectionShortcuts());
        identities.compareWith().ifPresent(panel::setComparisonControl);
        panel.setSignInFailures(identities.signInFailures());
        accessPanel = Optional.of(installTitled(panel));
        return panel;
    }

    private ScanServices scanServices() {
        return deps.scanServices().orElseThrow(McpScannerTab::professionalOnly);
    }

    private static IllegalStateException professionalOnly() {
        return new IllegalStateException(ScanUnavailable.NOTE);
    }

    public void installScans(ScansServices services) {
        ScansPanel panel = new ScansPanel(services, deps.uiReads());
        scansPanel = Optional.of(installTitled(panel));
    }

    private <T extends JComponent & TitledPanel> T installTitled(T panel) {
        panel.onTitleChange(inventoryTabs::refreshCounts);
        inventoryTabs.addTitled(panel, panel::title);
        return panel;
    }

    private Optional<SendToDestination> repeater() {
        return sendToDestinations.stream().filter(destination -> "Repeater".equals(destination.name())).findFirst();
    }

    public void setSendToShortcutSource(Supplier<String> userOptionsJson) {
        this.sendToShortcuts = new LiveSendToShortcuts(deps.uiReads(), userOptionsJson,
                inventory::refreshSendToShortcuts);
    }

    private void assemble() {
        configureInventory();
        seedFromConfig();
        serverConfigPanel.oauthConfig().setEndpointSupplier(() -> header.endpointField().getText().trim());
        configureDrawer();
        header.showConnectionIdentity(identities.connectionIdentityLine());
        identities.picker().ifPresent(header::showPrimaryPicker);
        header.showCredentialPrompt(credentialPrompt);
        add(header, BorderLayout.NORTH);
        add(drawer, BorderLayout.CENTER);
        add(scanFeature.bar(), BorderLayout.SOUTH);
        wireHeader();
        wireSubscriptions();
        refreshIdentityIndicators();
        renderer.render();
    }

    private void configureInventory() {
        SendToMenu sendTo = new SendToMenu(() -> sendToDestinations, this::sendToUnavailableReason,
                deps.logging()::logToError, () -> sendToShortcuts.get());
        SendAllMenu sendAll = new SendAllMenu(sendTo, new SendAllPrompt(deps.dialogOwner(), this), backgroundTasks);
        inventory.bindSendTo(sendTo, sendAll, repeaterRequests());
        scanFeature.bindInventory();
        inventory.bindCompletion(ValueCompletion.forClient(clientManager, this::isConnected, deps.dialogOwner()));
        inventory.tools().setSelectionPersistence(configStore, this::activeEndpoint);
        inventory.addTo(inventoryTabs);
    }

    private McpRepeaterRequestFactory repeaterRequests() {
        var session = clientManager.scannerSession();
        return new McpRepeaterRequestFactory(ScanSession.of(session::resolvedEndpoint, session::scannerHeaders),
                RequestGenerator.standard(), deps.requestRenderer(), deps.repeaterConnections());
    }

    private void configureDrawer() {
        scanFeature.addChecksSection(drawer);
        drawer.addSection(USERS_SECTION, 'U', identities.section());
        drawer.addSection(CLIENT_SECTION, 'I', ScrollableForm.wrap(ClientTab.of(new ClientIdentityPanel(configStore),
                oauthClient)));
        scanFeature.addRequestsSection(drawer);
        drawer.addSection(LOG_SECTION, 'L', loggerPanel);
        drawer.addSection(SETTINGS_SECTION, 'T', ScrollableForm.wrap(settingsPanel));
        scanFeature.openDefaultSection(drawer);
    }

    private void seedFromConfig() {
        Optional.ofNullable(configStore.endpoint()).ifPresent(header.endpointField()::setText);
        Optional.ofNullable(configStore.transport()).flatMap(McpScannerTab::transportNamed)
                .ifPresent(header.transportCombo()::setSelectedItem);
    }

    private static Optional<TransportType> transportNamed(String name) {
        try {
            return Optional.of(TransportType.valueOf(name));
        } catch (IllegalArgumentException ignored) {
            return Optional.empty();
        }
    }

    private void wireHeader() {
        serverConfigPanel.setReadinessListener(this::onOAuthSettingsChanged);
        header.endpointField().getDocument().addDocumentListener(
                new EndpointEditListener(header.endpointField(), this::onEndpointEdited));
        header.endpointField().addActionListener(e -> connectOnEnter());
        header.endpointField().addFocusListener(new FocusAdapter() {
            @Override
            public void focusLost(FocusEvent event) {
                commitEndpointOrigin();
            }
        });
        header.transportCombo().addActionListener(e -> Optional.ofNullable(selectedTransport())
                .ifPresent(selected -> configStore.setTransport(selected.name())));
        header.connectButton().addActionListener(e -> onPrimary());
    }

    private void wireSubscriptions() {
        eventLog.subscribe(errorAlert);
        inventory.onSelectionChange(renderer::refreshScanButton);
        clientManager.addDisconnectListener(externalDisconnect);
        identities.onChange(this::refreshIdentityIndicators);
    }

    private void openUsers() {
        drawer.expand(USERS_SECTION);
    }

    private void openOAuthClient() {
        drawer.expand(CLIENT_SECTION);
        SwingUtilities.invokeLater(oauthClient::reveal);
    }

    private void onOAuthSettingsChanged() {
        renderer.refreshPrimaryReadiness();
        identities.refresh();
        refreshCredentialPrompt();
    }

    private void refreshIdentityIndicators() {
        renderer.refreshPrimaryReadiness();
        drawer.relabel(USERS_SECTION, identities.tabTitle());
        refreshPrimaryHint();
        refreshCredentialPrompt();
    }

    private void refreshPrimaryHint() {
        boolean idle = !(state instanceof UiConnectionState.Connected || state instanceof UiConnectionState.Connecting);
        header.showPrimaryHint(idle ? identities.primaryHint() : null);
    }

    private void refreshCredentialPrompt() {
        credentialPrompt.show(credentialNeeds.need(state, connectAuth.connectNeed(), identities.refusedToolCalls()));
    }

    private TransportType selectedTransport() {
        return (TransportType) header.transportCombo().getSelectedItem();
    }

    private void onEndpointEdited(String endpoint, boolean hostChanged) {
        configStore.setEndpoint(endpoint);
        credentialNeeds.connectStarted();
        renderer.refreshPrimaryReadiness();
        if (hostChanged) {
            serverConfigPanel.oauthConfig().forgetPreviousServer();
        }
        serverConfigPanel.oauthConfig().onEndpointChanged();
        renderer.refreshScanButton();
    }

    private void replanScanButton() {
        scanFeature.view().forgetPlannedCounts();
        renderer.refreshScanButton();
    }

    private void alertOnError(McpEventLog.LogEntry entry) {
        if (entry.level() == McpEventLog.Level.ERROR) {
            SwingUtilities.invokeLater(() -> drawer.alert(LOG_SECTION, "New errors were logged"));
        }
    }

    private void onPrimary() {
        if (disconnects.isDisconnecting()) {
            return;
        }
        pendingReconnect.discard();
        if (state instanceof UiConnectionState.Connecting) {
            eventLog.info("Connection attempt cancelled");
        }
        if (state instanceof UiConnectionState.Connecting || state instanceof UiConnectionState.Connected) {
            dispatch(UiAction.DisconnectRequested.INSTANCE);
            return;
        }
        requestConnect();
    }

    private void connectOnEnter() {
        boolean idle = !(state instanceof UiConnectionState.Connecting || state instanceof UiConnectionState.Connected);
        if (idle && header.connectButton().isEnabled()) {
            header.connectButton().doClick();
        }
    }

    private boolean commitEndpointOrigin() {
        minedValueOrigin.commit(header.endpointField().getText());
        Optional<CredentialsCleared> cleared = credentialOrigin.commit(header.endpointField().getText());
        cleared.ifPresent(credentials -> overlayStatus(ConnectionStatus.credentialsCleared(credentials.message())));
        return cleared.isPresent();
    }

    private void requestConnect() {
        if (commitEndpointOrigin() && connectAuth.connectNeed().isPresent()) {
            refreshCredentialPrompt();
            return;
        }
        dispatch(attemptFactory.attemptFor(header.endpointField().getText(), selectedTransport(),
                connectAuth.authType()));
    }

    private void reconnectAs(Runnable switchUser) {
        scanFeature.cancelRunningScans();
        switchUser.run();
        reconnect();
    }

    private void reconnect() {
        Runnable connectAgain = pendingReconnect.request();
        if (!isDisconnected()) {
            dispatch(UiAction.DisconnectRequested.INSTANCE);
        }
        disconnects.whenIdle(connectAgain);
    }

    private void refreshAfterDisconnect() {
        renderer.refreshPrimaryReadiness();
    }

    private void requestDisconnect() {
        if (state instanceof UiConnectionState.Connected) {
            dispatch(UiAction.DisconnectRequested.INSTANCE);
        }
    }

    private void onExternalDisconnect() {
        if (state instanceof UiConnectionState.Connected) {
            eventLog.warn(McpClientManager.CONNECTION_LOST);
        }
        dispatch(UiAction.ExternalDisconnect.INSTANCE);
    }

    private void onAuthTerminallyFailed() {
        requireEdt();
        scanFeature.cancelRunningScans();
        eventLog.error("OAuth token refresh was rejected; the connection was closed");
        identities.primaryCredentials().sessionRejected();
        dispatch(UiAction.AuthTerminallyFailed.INSTANCE);
    }

    private static void requireEdt() {
        if (!SwingUtilities.isEventDispatchThread()) {
            throw new IllegalStateException("Must be called on the Event Dispatch Thread");
        }
    }

    private void dispatch(UiAction action) {
        requireEdt();
        boolean focusInside = focusIsInside();
        UiConnectionState previous = state;
        UiStateReducer.Reduction reduction = reducer.reduce(state, action);
        this.state = reduction.state();
        reduction.sideEffects().forEach(this::apply);
        renderer.render();
        identities.refresh();
        refreshPrimaryHint();
        refreshCredentialPrompt();
        if (focusInside && state.getClass() != previous.getClass()) {
            focusTargetForState().requestFocusInWindow();
        }
    }

    private JComponent focusTargetForState() {
        if (state instanceof UiConnectionState.Connected) {
            return inventory.focusTable();
        }
        if (state instanceof UiConnectionState.Connecting) {
            return header.connectButton();
        }
        return header.endpointField();
    }

    private boolean focusIsInside() {
        Component owner = KeyboardFocusManager.getCurrentKeyboardFocusManager().getFocusOwner();
        return owner != null && SwingUtilities.isDescendingFrom(owner, this);
    }

    private void apply(UiSideEffect effect) {
        applyConnectionEffect(effect);
        applyPanelEffect(effect);
    }

    private void applyConnectionEffect(UiSideEffect effect) {
        if (effect instanceof UiSideEffect.SpawnConnectWorker spawn) {
            spawnConnectWorker(spawn.attempt());
        } else if (effect instanceof UiSideEffect.CancelConnect cancel) {
            cancel.cancellable().cancel();
        } else if (effect instanceof UiSideEffect.RunDisconnect) {
            new DisconnectWorker(clientManager, deps.logging()::logToError,
                    disconnects.begin()).execute();
        } else if (effect instanceof UiSideEffect.ReleaseConnectionAuth) {
            releaseConnectionAuth();
        } else if (effect instanceof UiSideEffect.RetireConnection) {
            connectionFailures.retireConnection();
        } else if (effect instanceof UiSideEffect.SignInAgain) {
            reconnect();
        } else if (effect instanceof UiSideEffect.LogWarning warning) {
            eventLog.warn(warning.message());
        }
    }

    private void applyPanelEffect(UiSideEffect effect) {
        if (effect instanceof UiSideEffect.PublishOAuthStrategy publish) {
            serverConfigPanel.oauthConfig().publishOauthStrategy(publish.strategy());
        } else if (effect instanceof UiSideEffect.ClearOAuthStrategy) {
            serverConfigPanel.clearEstablishedAuth();
        } else if (effect instanceof UiSideEffect.ClearAutoDiscoveredOAuthFields) {
            serverConfigPanel.oauthConfig().clearAutoDiscoveredOAuth();
        } else if (effect instanceof UiSideEffect.PopulateInventory populate) {
            connectedTo(activeEndpoint());
            inventory.populate(populate.result());
        } else if (effect instanceof UiSideEffect.ClearInventory) {
            inventory.clear();
        }
    }

    private void connectedTo(String endpoint) {
        inventory.connectedTo(endpoint);
        accessPanel.ifPresent(panel -> panel.connectedTo(endpoint));
    }

    private void releaseConnectionAuth() {
        connectionAuth = null;
        deps.authHolder().clear();
    }

    private void spawnConnectWorker(ConnectAttempt attempt) {
        deps.identities().refusals().clear();
        credentialNeeds.connectStarted();
        ConnectWorker worker = new ConnectWorker(connectCoordinator, attempt,
                connectionFailures.beginConnection(), new ConnectHost());
        dispatch(new UiAction.ConnectWorkerAttached(worker.cancellable()));
        worker.execute();
    }

    private void onConnected(ConnectAttempt attempt, ConnectionAttemptResult outcome) {
        if (attempt.isOptionalGrant()) {
            serverConfigPanel.clearGrantSecrets();
        }
        ConnectionStatus status = describer.status(attempt, outcome);
        connectionAuth = Objects.requireNonNull(outcome.resolvedAuth());
        deps.authHolder().set(connectionAuth);
        recordConnectedUser(attempt, outcome);
        dispatch(new UiAction.ConnectSucceeded(outcome.result(), attempt.host(), status, outcome.oauthStrategy(),
                identities.connectedAs(attempt.identityId(), connectionAuth)));
        deps.burpNetworkingPrompt().withdraw();
        inventory.advertise(outcome.authorizationServer());
        replanScanButton();
        if (state instanceof UiConnectionState.Connected connected) {
            ConnectionSummary connection = describer.summary(attempt, outcome);
            inventory.showConnection(connection);
            inventory.serverInfo().showAuthDiscovery(authDiscoveryReports.after(attempt.endpoint(), connectionAuth));
            authenticationOverview.show(AuthenticationSummaryFactory.from(attempt, outcome, connected.connectedAs().name(),
                    serverConfigPanel.oauthConfig()::registrationFor));
            inventory.serverInfo().showAuthentication(authenticationOverview);
        }
    }

    private void recordConnectedUser(ConnectAttempt attempt, ConnectionAttemptResult outcome) {
        if (outcome.oauthStrategy() != null) {
            identities.primaryCredentials().signedIn(attempt.identityId(), outcome.oauthStrategy());
        } else if (outcome.autoResolutionLabel().isPresent()) {
            identities.primaryCredentials().detectedNoAuthentication(attempt.identityId());
        }
    }

    private void onCredentialsNeeded(String reason, CredentialNeed need) {
        if (!connectAuth.isOptionalGrantSelected()) {
            credentialNeeds.connectFailed(need);
        }
        onConnectFailed(reason);
    }

    private void onConnectFailed(String reason) {
        deps.logging().logToError("Connection failed: " + reason);
        eventLog.error("Connection failed: " + reason);
        dispatch(new UiAction.ConnectFailed(reason));
    }

    private void onUntrustedCertificate(String reason) {
        eventLog.debug("Connection failed: " + reason);
        dispatch(new UiAction.ConnectFailed(reason));
    }

    private void offerToTurnOffBurpNetworking() {
        if (deps.burpNetworkingPrompt().offerToTurnOff(this)) {
            configStore.setUseBurpNetworking(false);
            onPrimary();
        }
    }

    private Optional<String> sendToUnavailableReason() {
        if (sendToDestinations.isEmpty()) {
            return Optional.of("No Burp destinations are available");
        }
        return isConnected() ? Optional.empty() : Optional.of("Connect to an MCP server first");
    }

    private Optional<ConnectedIdentity> connectedIdentity() {
        return state instanceof UiConnectionState.Connected connected
                ? Optional.of(connected.connectedAs()) : Optional.empty();
    }

    private boolean isDisconnected() {
        return state instanceof UiConnectionState.Disconnected;
    }

    private boolean isConnecting() {
        return state instanceof UiConnectionState.Connecting;
    }

    private boolean isConnected() {
        return state instanceof UiConnectionState.Connected && clientManager.isConnected();
    }

    private String activeEndpoint() {
        return clientManager.isConnected() ? clientManager.scannerSession().resolvedEndpoint() : null;
    }

    private void overlayStatus(ConnectionStatus status) {
        renderer.overlay(status);
    }

    private AuthStrategy requireConnectionAuth() {
        if (connectionAuth == null) {
            throw new IllegalStateException("Connect before scanning");
        }
        return connectionAuth;
    }

    private final class ConnectHost implements ConnectWorker.Host {
        @Override
        public boolean isCurrent(ConnectAttempt attempt) {
            return state instanceof UiConnectionState.Connecting connecting && connecting.attempt() == attempt;
        }

        @Override
        public void dispatch(UiAction action) {
            McpScannerTab.this.dispatch(action);
        }

        @Override
        public void connected(ConnectAttempt attempt, ConnectionAttemptResult outcome) {
            onConnected(attempt, outcome);
        }

        @Override
        public void connectFailed(String reason) {
            onConnectFailed(reason);
        }

        @Override
        public void credentialsNeeded(String reason, CredentialNeed need) {
            onCredentialsNeeded(reason, need);
        }

        @Override
        public void untrustedCertificate(String reason) {
            onUntrustedCertificate(reason);
        }

        @Override
        public void burpRefusedStreamedReply(String reason) {
            onConnectFailed(reason);
            offerToTurnOffBurpNetworking();
        }
    }

    private final class ScanHost implements ScanSection.Host {
        @Override
        public UiConnectionState state() {
            return state;
        }

        @Override
        public AuthStrategy connectionAuth() {
            return requireConnectionAuth();
        }

        @Override
        public boolean isConnected() {
            return McpScannerTab.this.isConnected();
        }

        @Override
        public void showStatus(ConnectionStatus status) {
            overlayStatus(status);
        }

        @Override
        public void refreshScanButton() {
            renderer.refreshScanButton();
        }
    }

    private final class RenderHost implements ConnectionStateRenderer.Host {
        @Override
        public UiConnectionState state() {
            return state;
        }

        @Override
        public Optional<String> connectBlocker() {
            if (disconnects.isDisconnecting()) {
                return Optional.of(DISCONNECTING);
            }
            return connectAuth.connectBlocker();
        }
    }

    private final class PromptActions implements CredentialPrompt.Actions {
        @Override
        public void connect() {
            if (disconnects.isDisconnecting()) {
                reconnect();
            } else {
                onPrimary();
            }
        }

        @Override
        public void openOAuthClient() {
            McpScannerTab.this.openOAuthClient();
        }

        @Override
        public void openPrimaryUser() {
            openUsers();
            SwingUtilities.invokeLater(identities::focusPrimaryCredentials);
        }
    }

    private final class IdentitySectionShortcuts implements IdentityShortcuts {
        @Override
        public void addPeer() {
            addStarter(IdentityRole.PEER);
        }

        @Override
        public void addLowerPrivilegeUser() {
            addStarter(IdentityRole.LOWER);
        }

        @Override
        public void openIdentities() {
            openUsers();
        }

        private void addStarter(IdentityRole role) {
            identities.addStarter(role);
            openIdentities();
        }
    }
}
