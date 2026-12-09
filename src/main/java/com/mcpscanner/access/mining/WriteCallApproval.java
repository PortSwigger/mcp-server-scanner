package com.mcpscanner.access.mining;

@FunctionalInterface
public interface WriteCallApproval {

    WriteCallApproval REFUSE = batch -> false;

    boolean approve(WriteBatch batch);
}
