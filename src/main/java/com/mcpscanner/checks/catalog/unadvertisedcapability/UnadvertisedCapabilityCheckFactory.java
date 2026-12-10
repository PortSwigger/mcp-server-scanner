package com.mcpscanner.checks.catalog.unadvertisedcapability;

import com.mcpscanner.checks.api.CheckFactory;
import com.mcpscanner.checks.api.CheckLog;
import com.mcpscanner.checks.api.CheckServices;
import com.mcpscanner.checks.api.McpCheck;
import com.mcpscanner.checks.shared.session.ProbeSessions;

public final class UnadvertisedCapabilityCheckFactory implements CheckFactory {

    @Override
    public McpCheck create(CheckServices services) {
        CheckLog log = new CheckLog(services.eventLog(), UnadvertisedCapabilityDescriptor.DESCRIPTOR.id());
        return new UnadvertisedCapabilityCheck(new CapabilityHostTrial(
                new ProbeSessions(services.authStrategy(), services.streamingFallbacks()),
                new UnadvertisedCapabilityIssues(UnadvertisedCapabilityDescriptor.DESCRIPTOR),
                services.scanSelections(), log));
    }
}
