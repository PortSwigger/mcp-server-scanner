package com.mcpscanner.passive;

record HandOverLimits(int capacity, long backlogBytes, long exchangeBytes) {

    static HandOverLimits withCapacity(int capacity) {
        return new HandOverLimits(capacity, PassiveScanAudit.DEFAULT_BACKLOG_BYTES,
                PassiveScanAudit.DEFAULT_EXCHANGE_BYTES);
    }
}
