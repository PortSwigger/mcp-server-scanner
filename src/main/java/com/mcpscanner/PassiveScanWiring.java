package com.mcpscanner;

import burp.api.montoya.MontoyaApi;
import com.mcpscanner.passive.PassiveOnlyAudits;
import com.mcpscanner.passive.PassiveScanAudit;

record PassiveScanWiring(PassiveScanAudit audit) {

    static PassiveScanWiring create(MontoyaApi api, ExtensionFoundation foundation, ConnectionWiring connection) {
        PassiveScanAudit audit = new PassiveScanAudit(foundation.configStore()::passivelyScanReceived,
                new PassiveOnlyAudits(api.scanner()), foundation.eventLog(), PassiveScanAudit.DEFAULT_CAPACITY);
        connection.handOverReceivedTo(audit);
        return new PassiveScanWiring(audit);
    }

    void addShutdownHooks(ShutdownHooks shutdown) {
        shutdown.add("Passive scan hand-off", audit::close);
    }
}
