package com.mcpscanner.ui.access;

import com.mcpscanner.identity.Identity;
import com.mcpscanner.identity.IdentityRegistry;

import java.util.List;

public record OtherUsers(int count, List<String> awaitingCredential) {

    public static final OtherUsers NONE = new OtherUsers(0, List.of());

    public OtherUsers {
        awaitingCredential = List.copyOf(awaitingCredential);
    }

    public static OtherUsers in(IdentityRegistry registry) {
        return new OtherUsers(registry.otherUserCount(),
                registry.awaitingCredential().stream().map(Identity::name).toList());
    }
}
