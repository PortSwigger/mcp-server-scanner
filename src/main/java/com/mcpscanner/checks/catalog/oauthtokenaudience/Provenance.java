package com.mcpscanner.checks.catalog.oauthtokenaudience;

record Provenance(String obtained) {

    static Provenance secondClient(String clientId, String grant) {
        return new Provenance("The scanner registered client " + clientId + " at the same authorization server and "
                + "obtained a token for it by " + grant + ", without naming this server.");
    }
}
