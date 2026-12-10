package com.mcpscanner;

import com.mcpscanner.auth.CurrentAuthHolder;
import com.mcpscanner.client.TransportType;
import com.mcpscanner.scan.SendToConnectionPolicy;
import com.mcpscanner.scan.request.ClientRegistrationRequestFactory;
import com.mcpscanner.scan.request.McpHttpRequestFactory;
import com.mcpscanner.scan.request.ScanMessageRenderer;
import com.mcpscanner.scan.request.ScanRequestRenderer;

import java.util.List;

record RequestBuildingWiring(CurrentAuthHolder authHolder,
                             ScanMessageRenderer requestRenderer,
                             ScanMessageRenderer estimateRenderer,
                             SendToConnectionPolicy sendToConnections) {

    static RequestBuildingWiring create(ExtensionFoundation foundation, ConnectionWiring connection,
                                        CurrentAuthHolder authHolder) {
        return new RequestBuildingWiring(authHolder, requestRenderer(connection), estimateRenderer(connection),
                new SendToConnectionPolicy(foundation.configStore()::handleSendToAuthentication,
                        () -> connection.scannerSession().transportType() == TransportType.SSE,
                        connection.sseProxy()::captureScanConnection, connection.scannerSession()::scannerHeaders));
    }

    private static ScanMessageRenderer requestRenderer(ConnectionWiring connection) {
        return new ScanRequestRenderer(new McpHttpRequestFactory(connection.scannerSession()::nextRequestId,
                connection.operationFramer())::build,
                new ClientRegistrationRequestFactory());
    }

    private static ScanMessageRenderer estimateRenderer(ConnectionWiring connection) {
        return new ScanRequestRenderer(new McpHttpRequestFactory(() -> 0L, connection.operationFramer())::build,
                new ClientRegistrationRequestFactory());
    }

    List<Runnable> sessionResets() {
        return List.of(authHolder::clear);
    }
}
