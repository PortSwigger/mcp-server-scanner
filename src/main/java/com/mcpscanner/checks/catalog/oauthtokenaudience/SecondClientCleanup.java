package com.mcpscanner.checks.catalog.oauthtokenaudience;

import com.mcpscanner.checks.api.CheckLog;
import com.mcpscanner.checks.shared.oauth.ClientCleanup;
import com.mcpscanner.checks.shared.oauth.ClientCredentials;
import com.mcpscanner.checks.shared.oauth.GrantedToken;
import com.mcpscanner.checks.shared.oauth.IssuedToken;
import com.mcpscanner.checks.shared.oauth.ProbeClientRegistrar;
import com.mcpscanner.checks.shared.oauth.TokenRevocation;

import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

final class SecondClientCleanup {

    private final ProbeClientRegistrar registrar;
    private final TokenRevocation revocation;
    private final CheckLog log;
    private final List<ClientGrant> grants = new CopyOnWriteArrayList<>();

    SecondClientCleanup(ProbeClientRegistrar registrar, TokenRevocation revocation, CheckLog log) {
        this.registrar = registrar;
        this.revocation = revocation;
        this.log = log;
    }

    ProbeClientRegistrar registrar() {
        return registrar;
    }

    void granted(ClientCredentials client, GrantedToken token) {
        grants.add(new ClientGrant(client, token.issuedRefreshFirst()));
    }

    String release() {
        int issued = grants.stream().mapToInt(grant -> grant.tokens().size()).sum();
        int left;
        ClientCleanup clients;
        try {
            left = grants.stream().mapToInt(grant -> revocation.revoke(grant.client(), grant.tokens()).size()).sum();
        } finally {
            grants.clear();
            clients = deleteClients();
        }
        return new SecondClientAftermath(issued, issued - left, clients).sentence();
    }

    private ClientCleanup deleteClients() {
        ClientCleanup clients = registrar.deleteRegisteredClients();
        log.info(clients.summary());
        return clients;
    }

    private record ClientGrant(ClientCredentials client, List<IssuedToken> tokens) {
    }
}
