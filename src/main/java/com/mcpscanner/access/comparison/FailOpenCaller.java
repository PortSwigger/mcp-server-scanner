package com.mcpscanner.access.comparison;

import com.mcpscanner.checks.api.Principal;

enum FailOpenCaller {
    NO_CREDENTIAL(Principal.ANONYMOUS_NAME, FailOpenMetadata.SERVER_NO_CREDENTIAL_NAME,
            FailOpenMetadata.SERVER_NO_CREDENTIAL_BACKGROUND),
    FAKE_TOKEN(Principal.FAKE_TOKEN_NAME, FailOpenMetadata.SERVER_FAKE_TOKEN_NAME,
            FailOpenMetadata.SERVER_FAKE_TOKEN_BACKGROUND);

    private final String callerName;
    private final String serverIssueName;
    private final String serverBackground;

    FailOpenCaller(String callerName, String serverIssueName, String serverBackground) {
        this.callerName = callerName;
        this.serverIssueName = serverIssueName;
        this.serverBackground = serverBackground;
    }

    String callerName() {
        return callerName;
    }

    String serverIssueName() {
        return serverIssueName;
    }

    String serverBackground() {
        return serverBackground;
    }
}
