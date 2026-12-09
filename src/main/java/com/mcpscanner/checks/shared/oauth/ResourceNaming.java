package com.mcpscanner.checks.shared.oauth;

import java.util.Map;

public enum ResourceNaming {

    THE_SERVERS_RESOURCE {
        @Override
        void applyTo(Map<String, String> parameters) {
        }
    },
    NO_RESOURCE {
        @Override
        void applyTo(Map<String, String> parameters) {
            parameters.remove("resource");
        }
    };

    abstract void applyTo(Map<String, String> parameters);
}
