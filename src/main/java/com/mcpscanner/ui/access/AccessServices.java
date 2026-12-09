package com.mcpscanner.ui.access;

import com.mcpscanner.access.AccessMatrix;
import com.mcpscanner.access.CheckAccessRunner;
import com.mcpscanner.access.OwnerRequests;
import com.mcpscanner.access.WriteReplayConfirmations;

import java.util.Optional;
import java.util.function.Supplier;

public record AccessServices(AccessMatrix matrix, CheckAccessRunner runner, OwnerRequests requests,
                             WriteReplayConfirmations confirmations, Runnable refreshListings,
                             Supplier<OtherUsers> otherUsers, Optional<MiningServices> mining) {

    public AccessServices(AccessMatrix matrix, CheckAccessRunner runner, OwnerRequests requests,
                          WriteReplayConfirmations confirmations, Runnable refreshListings,
                          Supplier<OtherUsers> otherUsers) {
        this(matrix, runner, requests, confirmations, refreshListings, otherUsers, Optional.empty());
    }

    public AccessServices withMining(MiningServices services) {
        return new AccessServices(matrix, runner, requests, confirmations, refreshListings, otherUsers,
                Optional.of(services));
    }
}
