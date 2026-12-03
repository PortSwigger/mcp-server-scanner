package com.mcpscanner.ui.identities;

import com.mcpscanner.identity.Identity;

final class CredentialLabel {

    static final String NEEDS_CREDENTIALS = "(needs credentials)";

    private CredentialLabel() {
    }

    static String of(Identity identity, boolean ready) {
        return ready ? identity.name() : identity.name() + " " + NEEDS_CREDENTIALS;
    }
}
