package com.mcpscanner.client;

import com.mcpscanner.config.ClientIdentityProvider;
import com.mcpscanner.config.ResourceCap;
import com.mcpscanner.core.protocol.McpResponses;
import com.mcpscanner.http.ReceivedExchanges;
import com.mcpscanner.logging.LogRedaction;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.McpMethods;
import com.mcpscanner.mcp.McpToolDefinition;
import com.mcpscanner.mcp.ServerMetadata;
import java.net.http.HttpClient;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.function.Consumer;
import java.util.function.Function;
import java.util.function.ToLongFunction;

public class McpClientManager {

    public static final String CONNECTION_LOST = "Connection lost: the MCP session ended";

    private static final String COMPLETIONS_CAPABILITY = "completions";
    private static final String NOT_CONNECTED = "Not connected to an MCP server";

    private final McpEventLog eventLog;
    private final McpScannerSession scannerSession;
    private final ConnectToolsListRecording toolsListRecording;

    private McpDiscoveryClient discoveryClient;
    private volatile ServerMetadata serverMetadata = ServerMetadata.empty();
    private volatile boolean connected;
    private final CopyOnWriteArrayList<Runnable> disconnectListeners = new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<Runnable> connectionLostListeners = new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<Consumer<PrimaryConnection>> connectListeners = new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<Runnable> connectAttemptListeners = new CopyOnWriteArrayList<>();
    private final CopyOnWriteArrayList<Consumer<List<McpToolDefinition>>> knownToolsListeners =
            new CopyOnWriteArrayList<>();
    private final AtomicBoolean sseProxyAvailable = new AtomicBoolean(true);
    private final OperationRequests operations;
    private volatile ToLongFunction<ResourceCap> resourceCaps = ResourceCap::defaultValue;
    private volatile CapabilityProbe capabilityProbe = CapabilityProbe.NONE;

    public McpClientManager(McpEventLog eventLog) {
        this(eventLog, ClientIdentityProvider.defaults(), JdkProtocolHttpTransport::new, ReceivedExchanges.NONE);
    }

    public McpClientManager(McpEventLog eventLog, ClientIdentityProvider identityProvider,
                            ProtocolHttpTransport httpTransport) {
        this(eventLog, identityProvider, httpTransport, ReceivedExchanges.NONE);
    }

    public McpClientManager(McpEventLog eventLog, ClientIdentityProvider identityProvider,
                            ProtocolHttpTransport httpTransport, ReceivedExchanges receivedExchanges) {
        this(eventLog, identityProvider, httpClient -> httpTransport, receivedExchanges);
    }

    McpClientManager(McpEventLog eventLog, McpScannerSession scannerSession) {
        this.eventLog = Objects.requireNonNull(eventLog, "eventLog");
        this.operations = new OperationRequests(eventLog);
        this.scannerSession = Objects.requireNonNull(scannerSession, "scannerSession");
        this.toolsListRecording = ConnectToolsListRecording.sseOnly();
    }

    private McpClientManager(McpEventLog eventLog, ClientIdentityProvider identityProvider,
                             Function<HttpClient, ProtocolHttpTransport> transportFactory,
                             ReceivedExchanges receivedExchanges) {
        this.eventLog = Objects.requireNonNull(eventLog, "eventLog");
        this.operations = new OperationRequests(eventLog);
        HttpClient httpClient = McpHttpClients.upstream();
        this.toolsListRecording = new ConnectToolsListRecording(
                operations.counting(transportFactory.apply(httpClient)));
        this.scannerSession = new McpScannerSession(httpClient, toolsListRecording, eventLog,
                sseProxyAvailable::get, identityProvider, receivedExchanges);
    }

    public void setSseProxyAvailable(boolean available) {
        sseProxyAvailable.set(available);
    }

    public McpScannerSession scannerSession() {
        return scannerSession;
    }

    public void applySessionSettings(ScannerSessionSettings settings) {
        settings.applyTo(scannerSession);
        setResourceCaps(settings.resourceCaps());
    }

    public void setResourceCaps(ToLongFunction<ResourceCap> resourceCaps) {
        this.resourceCaps = Objects.requireNonNull(resourceCaps);
    }

    public void beginConnectAttempt() {
        connectAttemptListeners.forEach(Runnable::run);
    }

    public void addConnectAttemptListener(Runnable listener) {
        connectAttemptListeners.add(Objects.requireNonNull(listener, "listener"));
    }

    public ConnectResult connect(McpServerConfig config) {
        disconnect();
        try {
            return connectAndDiscover(config);
        } catch (RuntimeException error) {
            clearConnectionStateAfterFailure();
            throw error;
        }
    }

    private synchronized ConnectResult connectAndDiscover(McpServerConfig config) {
        RecordedCatalog recorded = toolsListRecording.record(scannerSession, () -> connectThenDiscover(config));
        ConnectResult catalog = recorded.catalog();
        serverMetadata = catalog.serverMetadata();
        connected = true;
        notifyConnect(new PrimaryConnection(config.endpoint(),
                Objects.requireNonNullElse(scannerSession.transportType(), config.transport()), catalog,
                recorded.toolsList()));
        return catalog;
    }

    private ConnectResult connectThenDiscover(McpServerConfig config) {
        operations.measure("Connect", () -> {
            scannerSession.connect(config);
            observeLegacyDiscovery();
        });
        discoveryClient = new McpDiscoveryClient(scannerSession, eventLog, resourceCaps);
        eventLog.info("Connected to MCP server: " + LogRedaction.redactQuery(config.endpoint()));
        if (config.transport() == TransportType.SSE) {
            eventLog.info("SSE message endpoint: " + LogRedaction.redactQuery(scannerSession.resolvedEndpoint()));
        }
        ConnectResult catalog = operations.measure("Discovery",
                () -> discoveryClient.discoverCatalog(this::notifyKnownTools));
        eventLog.info(formatDiscoverySummary(catalog.tools().size(), catalog.resources().size(),
                catalog.resourceTemplates().size(), catalog.prompts().size()));
        return catalog.withAnsweredCapabilities(operations.measure("Unadvertised capability probes",
                () -> capabilityProbe.answered(scannerSession, catalog)));
    }

    private void observeLegacyDiscovery() {
        if (scannerSession.transportType() != TransportType.STREAMABLE_HTTP) {
            return;
        }
        try {
            McpResponses.Reply reply = scannerSession.catalog(McpMethods.SERVER_DISCOVER, null);
            if (reply.result() != null) {
                eventLog.info("server/discover accepted under the negotiated older version");
            } else if (reply.error() != null && methodNotFound(reply.error())) {
                eventLog.info("server/discover method not found under the negotiated older version");
            } else {
                eventLog.info("server/discover returned another response under the negotiated older version");
            }
        } catch (RuntimeException failed) {
            eventLog.info("server/discover observation failed under the negotiated older version");
        }
    }

    private static boolean methodNotFound(Map<String, Object> error) {
        return error.get("code") instanceof Number code && code.intValue() == -32601;
    }

    public void probeCapabilitiesWith(CapabilityProbe probe) {
        capabilityProbe = Objects.requireNonNull(probe, "probe");
    }

    public void addConnectListener(Consumer<PrimaryConnection> listener) {
        connectListeners.add(Objects.requireNonNull(listener, "listener"));
    }

    public void addKnownToolsListener(Consumer<List<McpToolDefinition>> listener) {
        knownToolsListeners.add(Objects.requireNonNull(listener, "listener"));
    }

    private void notifyKnownTools(List<McpToolDefinition> tools) {
        for (Consumer<List<McpToolDefinition>> listener : knownToolsListeners) {
            try {
                listener.accept(tools);
            } catch (RuntimeException e) {
                eventLog.warn("Known tools listener failed: " + e.getMessage());
            }
        }
    }

    private void notifyConnect(PrimaryConnection connection) {
        for (Consumer<PrimaryConnection> listener : connectListeners) {
            try {
                listener.accept(connection);
            } catch (RuntimeException e) {
                eventLog.warn("Connect listener failed: " + e.getMessage());
            }
        }
    }

    private static String formatDiscoverySummary(int tools, int resources, int templates, int prompts) {
        return "Discovered " + plural(tools, "tool")
                + ", " + plural(resources, "resource")
                + ", " + plural(templates, "resource template")
                + ", " + plural(prompts, "prompt");
    }

    private static String plural(int count, String singular) {
        return count + " " + singular + (count == 1 ? "" : "s");
    }


    public CompletionOutcome complete(CompletionRequest request) {
        if (!connected) {
            return new CompletionOutcome.Failed(NOT_CONNECTED);
        }
        if (!completionsAdvertised()) {
            return new CompletionOutcome.NotAdvertised();
        }
        return new McpCompletionClient(scannerSession).complete(request);
    }

    public boolean completionsAdvertised() {
        Map<String, Object> capabilities = serverMetadata.capabilities();
        return connected && capabilities != null && capabilities.containsKey(COMPLETIONS_CAPABILITY);
    }

    public void disconnect() {
        boolean wasConnected;
        synchronized (this) {
            wasConnected = connected;
            forgetConnection();
        }
        scannerSession.disconnect();
        if (wasConnected) {
            eventLog.info("Disconnected from MCP server");
            notifyDisconnect();
        }
    }


    public void addConnectionLostListener(Runnable listener) {
        connectionLostListeners.add(Objects.requireNonNull(listener, "listener"));
    }

    public void connectionLost() {
        if (!connected) {
            return;
        }
        for (Runnable listener : connectionLostListeners) {
            try {
                listener.run();
            } catch (Exception e) {
                eventLog.warn("Connection-lost listener failed: " + e.getMessage());
            }
        }
        disconnect();
    }

    public void addDisconnectListener(Runnable listener) {
        if (listener != null) {
            disconnectListeners.add(listener);
        }
    }

    public void removeDisconnectListener(Runnable listener) {
        if (listener != null) {
            disconnectListeners.remove(listener);
        }
    }

    private void notifyDisconnect() {
        for (Runnable listener : disconnectListeners) {
            try {
                listener.run();
            } catch (Exception e) {
                eventLog.warn("Disconnect listener failed: " + e.getMessage());
            }
        }
    }

    public void shutdown() {
        disconnect();
        scannerSession.stopBodyReaders();
    }

    public boolean isConnected() {
        return connected;
    }

    private void clearConnectionStateAfterFailure() {
        synchronized (this) {
            forgetConnection();
        }
        scannerSession.disconnect();
        notifyKnownTools(List.of());
    }

    private void forgetConnection() {
        connected = false;
        discoveryClient = null;
        serverMetadata = ServerMetadata.empty();
    }
}
