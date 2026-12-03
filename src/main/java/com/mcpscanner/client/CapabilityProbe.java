package com.mcpscanner.client;

import com.mcpscanner.mcp.capability.GatedMethod;

import java.util.Set;

public interface CapabilityProbe {

    CapabilityProbe NONE = (session, catalog) -> Set.of();

    Set<GatedMethod> answered(McpScannerSession session, ConnectResult catalog);
}
