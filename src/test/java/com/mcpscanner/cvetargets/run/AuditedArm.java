package com.mcpscanner.cvetargets.run;

import com.mcpscanner.mcp.LaunchedSelections;

public record AuditedArm(ArmAudit audit, ArmProbeService probeService, ArmLateIssues lateIssues,
                         LaunchedSelections selections) {

    public AuditedArm(ArmAudit audit, ArmProbeService probeService) {
        this(audit, probeService, new ArmLateIssues(), new LaunchedSelections());
    }
}
