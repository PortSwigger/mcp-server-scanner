package com.mcpscanner.checks.catalog.ssrffilterbypass;

import java.util.Arrays;
import java.util.List;
import java.util.stream.Stream;

record Lead(LoopbackSpelling spelling, SentUrl loopback, boolean connects) {

    static List<Lead> find(FieldSender sender, int targetPort, Refusal refusal, String scheme) {
        List<Lead> addresses = Arrays.stream(AddressSpelling.values())
                .map(spelling -> send(sender, spelling, targetPort, scheme))
                .filter(lead -> lead.notRefused(refusal))
                .toList();
        return Stream.concat(addresses.stream(), NameLeads.find(sender, targetPort, refusal, scheme).stream())
                .toList();
    }

    static Lead send(FieldSender sender, LoopbackSpelling spelling, int port, String scheme) {
        return new Lead(spelling, sender.send(ProbeUrl.loopback(scheme, spelling.loopbackHost(), port)), false);
    }

    boolean notRefused(Refusal refusal) {
        return loopback.answered() && !refusal.repeatedBy(loopback);
    }

    Lead connecting() {
        return new Lead(spelling, loopback, true);
    }

    Lead withLoopback(SentUrl kept) {
        return new Lead(spelling, kept, connects);
    }
}
