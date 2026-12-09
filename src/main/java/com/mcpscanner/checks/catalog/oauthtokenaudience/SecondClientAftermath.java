package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.checks.shared.oauth.ClientCleanup;

record SecondClientAftermath(int tokensIssued, int tokensRevoked, ClientCleanup clients) {

    String sentence() {
        return "Afterwards the scanner revoked " + tokensRevoked + " of the " + tokensIssued + " tokens it was "
                + "issued and deleted " + clients.deleted() + " of the " + clients.registered() + " clients it "
                + "registered" + (everythingReleased() ? "." : "; the extension log names what was left live.");
    }

    private boolean everythingReleased() {
        return tokensRevoked == tokensIssued && clients.leftClientIds().isEmpty();
    }
}
