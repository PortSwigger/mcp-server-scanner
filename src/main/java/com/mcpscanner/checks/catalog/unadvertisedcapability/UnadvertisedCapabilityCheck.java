package com.mcpscanner.checks.catalog.unadvertisedcapability;

import com.mcpscanner.checks.api.CheckDescriptor;
import com.mcpscanner.checks.api.HostTrial;
import com.mcpscanner.checks.api.RetryingHostCheck;

import java.util.List;

public final class UnadvertisedCapabilityCheck implements RetryingHostCheck {

    private final List<HostTrial> trials;

    UnadvertisedCapabilityCheck(HostTrial trial) {
        this.trials = List.of(trial);
    }

    @Override
    public CheckDescriptor descriptor() {
        return UnadvertisedCapabilityDescriptor.DESCRIPTOR;
    }

    @Override
    public List<HostTrial> trials() {
        return trials;
    }

    @Override
    public int seedCallsPerRun() {
        return 0;
    }
}
