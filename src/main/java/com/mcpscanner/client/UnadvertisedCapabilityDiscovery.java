package com.mcpscanner.client;

import com.fasterxml.jackson.databind.JsonNode;
import com.mcpscanner.logging.McpEventLog;
import com.mcpscanner.mcp.McpObjectMapper;
import com.mcpscanner.mcp.capability.AdvertisedCapabilities;
import com.mcpscanner.mcp.capability.GatedMethod;
import com.mcpscanner.mcp.capability.ProbeInputs;
import com.mcpscanner.mcp.capability.UnknownMethodControl;
import com.mcpscanner.core.protocol.McpResponses.Reply;

import java.util.EnumMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Collectors;

public final class UnadvertisedCapabilityDiscovery implements CapabilityProbe {

    private static final List<GatedMethod> STATELESS = List.of(GatedMethod.COMPLETION);

    private final McpEventLog eventLog;

    public UnadvertisedCapabilityDiscovery(McpEventLog eventLog) {
        this.eventLog = eventLog;
    }

    @Override
    public Set<GatedMethod> answered(McpScannerSession session, ConnectResult catalog) {
        ProbeInputs inputs = ProbeInputs.fromCatalog(catalog.prompts(), catalog.resourceTemplates(),
                catalog.resources());
        Map<GatedMethod, JsonNode> answers = new EnumMap<>(GatedMethod.class);
        AdvertisedCapabilities.of(catalog.serverMetadata().capabilities(), session.negotiatedProtocolVersion())
                .unadvertised(STATELESS)
                .forEach(method -> method.params(inputs).ifPresent(params -> probe(session, method, params, answers)));
        return answers.isEmpty() ? Set.of() : admitted(session, answers);
    }

    private void probe(McpScannerSession session, GatedMethod method, String params,
                       Map<GatedMethod, JsonNode> answers) {
        Optional<JsonNode> result = successfulResult(reply(session, method.method(), params));
        if (method.answeredBy(result)) {
            answers.put(method, result.get());
        }
    }

    private Set<GatedMethod> admitted(McpScannerSession session, Map<GatedMethod, JsonNode> answers) {
        UnknownMethodControl control = control(reply(session, UnknownMethodControl.method(),
                UnknownMethodControl.PARAMS));
        Set<GatedMethod> admitted = answers.entrySet().stream()
                .filter(answer -> control.admits(answer.getKey(), answer.getValue()))
                .map(Map.Entry::getKey)
                .collect(Collectors.toUnmodifiableSet());
        admitted.forEach(method -> eventLog.info(method.method() + " answered although "
                + method.capability().label() + " is not advertised; Scan will include it"));
        return admitted;
    }

    private static UnknownMethodControl control(Optional<Reply> reply) {
        if (reply.filter(UnadvertisedCapabilityDiscovery::isError).isPresent()) {
            return UnknownMethodControl.refused();
        }
        return successfulResult(reply).map(UnknownMethodControl::answered).orElseGet(UnknownMethodControl::unanswered);
    }

    private static Optional<Reply> reply(McpScannerSession session, String method, String params) {
        try {
            return Optional.ofNullable(session.call(method, params));
        } catch (RuntimeException unanswered) {
            return Optional.empty();
        }
    }

    private static Optional<JsonNode> successfulResult(Optional<Reply> reply) {
        return reply.filter(answer -> !isError(answer) && answer.result() != null)
                .map(answer -> McpObjectMapper.INSTANCE.valueToTree(answer.result()));
    }

    private static boolean isError(Reply reply) {
        return reply.error() != null && !reply.error().isEmpty();
    }
}
