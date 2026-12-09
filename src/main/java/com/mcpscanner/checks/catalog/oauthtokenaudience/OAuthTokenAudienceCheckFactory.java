package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.checks.api.CheckFactory;
import com.mcpscanner.checks.api.CheckServices;
import com.mcpscanner.checks.api.McpCheck;

public final class OAuthTokenAudienceCheckFactory implements CheckFactory {

    @Override
    public McpCheck create(CheckServices services) {
        return new OAuthTokenAudienceCheck(services.authStrategy(), services.eventLog(), services.signedInConsent());
    }
}
