package com.mcpscanner.checks.catalog.unadvertisedcapability;

import burp.api.montoya.http.message.HttpRequestResponse;
import com.mcpscanner.checks.api.CheckLog;
import com.mcpscanner.checks.api.SkipReason;
import com.mcpscanner.mcp.capability.AdvertisedCapabilities;
import com.mcpscanner.mcp.capability.GatedMethod;
import com.mcpscanner.mcp.capability.ProbeInputs;
import com.mcpscanner.mcp.capability.UnknownMethodControl;

import java.util.ArrayList;
import java.util.List;
import java.util.Optional;

final class CapabilityProbing {

    private static final List<GatedMethod> LISTINGS = List.of(GatedMethod.PROMPTS_LIST,
            GatedMethod.RESOURCE_TEMPLATES_LIST, GatedMethod.RESOURCES_LIST, GatedMethod.TOOLS_LIST);
    private static final List<GatedMethod> OPERATIONS = List.of(GatedMethod.COMPLETION, GatedMethod.LOGGING,
            GatedMethod.RESOURCE_SUBSCRIPTION);

    private final ProbeSender sender;
    private final CheckLog log;
    private final String url;
    private final List<ProbeReply> sent = new ArrayList<>();

    CapabilityProbing(ProbeSender sender, CheckLog log, String url) {
        this.sender = sender;
        this.log = log;
        this.url = url;
    }

    ProbeFindings run(AdvertisedCapabilities advertised, ProbeInputs selectedItems) {
        advertised.undefined().forEach(method -> notRun(method, SkipReason.notApplicable("the negotiated protocol "
                + "version " + advertised.protocolVersion() + " defines no " + method.capability().label()
                + " capability")));
        List<GatedMethod> unadvertised = advertised.unadvertised();
        List<ProbeReply> replies = new ArrayList<>(listings(unadvertised));
        OPERATIONS.stream().filter(unadvertised::contains)
                .forEach(method -> operation(method, selectedItems).ifPresent(replies::add));
        List<ProbeReply> answered = replies.stream().filter(ProbeReply::answered).toList();
        boolean reached = sent.stream().map(ProbeReply::exchange).anyMatch(ProbeReply::reached);
        return answered.isEmpty() ? ProbeFindings.nothingAnswered(reached) : controlled(answered);
    }

    boolean probedAnything() {
        return !sent.isEmpty();
    }

    private List<ProbeReply> listings(List<GatedMethod> unadvertised) {
        return LISTINGS.stream().filter(unadvertised::contains)
                .flatMap(listing -> listing.params(ProbeInputs.none())
                        .flatMap(params -> probe(listing, params)).stream())
                .toList();
    }

    private Optional<ProbeReply> operation(GatedMethod method, ProbeInputs inputs) {
        Optional<String> params = method.params(inputs);
        if (params.isEmpty()) {
            notRun(method, MissingInput.reason(method));
            return Optional.empty();
        }
        Optional<ProbeReply> reply = probe(method, params.get());
        reply.filter(answered -> answered.result().isPresent())
                .flatMap(answered -> method.undoneBy())
                .ifPresent(undo -> sender.send(undo, params.get()));
        return reply;
    }

    private Optional<ProbeReply> probe(GatedMethod method, String params) {
        Optional<ProbeReply> reply = sender.send(method.method(), params).map(exchange -> new ProbeReply(method, exchange));
        reply.ifPresent(sent::add);
        return reply;
    }

    private ProbeFindings controlled(List<ProbeReply> answered) {
        Optional<HttpRequestResponse> exchange = sender.send(UnknownMethodControl.method(), UnknownMethodControl.PARAMS);
        UnknownMethodControl control = ProbeReply.control(exchange);
        List<ProbeReply> admitted = answered.stream()
                .filter(reply -> control.admits(reply.method(), reply.result().orElseThrow()))
                .toList();
        return new ProbeFindings(admitted, answered.size(), true, exchange, control.outcome());
    }

    private void notRun(GatedMethod method, SkipReason reason) {
        log.notRun("the " + method.method() + " probe on " + url, reason);
    }
}
