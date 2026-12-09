package com.mcpscanner.checks.catalog.ssrffilterbypass;

import java.util.Arrays;
import java.util.List;

final class NameLeads {

    private NameLeads() {
    }

    static List<Lead> find(FieldSender sender, int targetPort, Refusal refusal, String scheme) {
        return Arrays.stream(LoopbackName.values())
                .map(name -> Lead.send(sender, name, targetPort, scheme))
                .filter(lead -> lead.notRefused(refusal))
                .filter(lead -> PortDependence.shown(sender, lead, targetPort))
                .findFirst()
                .map(Lead::connecting)
                .stream().toList();
    }
}
