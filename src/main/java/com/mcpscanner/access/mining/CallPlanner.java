package com.mcpscanner.access.mining;

import com.mcpscanner.identity.SentValue;
import com.mcpscanner.mcp.McpPromptDefinition;
import com.mcpscanner.mcp.McpResourceDefinition;
import com.mcpscanner.scan.UriTemplateExpansion;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

final class CallPlanner {

    private static final int LISTED_RESOURCE_SLOTS = 1;

    private final MiningCatalog catalog;
    private final ToolGate gate;

    CallPlanner(MiningCatalog catalog, ToolGate gate) {
        this.catalog = catalog;
        this.gate = gate;
    }

    List<MiningCall> firstPass() {
        return Stream.of(
                        callableTools().map(tool -> MiningCall.ToolCall.first(tool.tool())),
                        readableResources().map(resource -> new MiningCall.ResourceRead(resource.uri())),
                        Stream.of(new MiningCall.ResourceListing()),
                        promptsToGet().map(MiningCall.PromptGet::new))
                .<MiningCall>flatMap(calls -> calls)
                .toList();
    }

    int mostRequests(MiningSettings settings) {
        long firstPass = callableTools().count() + readableResources().count()
                + promptsToGet().count() + settings.listPages();
        long slots = callableTools().mapToLong(tool -> tool.slots().size()).sum()
                + templatesToExpand().mapToLong(template -> template.slots().size()).sum();
        long fedPasses = (long) (settings.passes() - 1) * settings.valuesPerArgument() * (slots + LISTED_RESOURCE_SLOTS);
        return (int) Math.min(Integer.MAX_VALUE, (firstPass + fedPasses) * StableExchange.MOST_SENDS_PER_CALL);
    }

    List<MiningCall> fedPass(IdentitySightings sightings) {
        return Stream.of(
                        callableTools().flatMap(tool -> fedToolCalls(tool, sightings)),
                        templatesToExpand().flatMap(template -> fedTemplateReads(template, sightings)),
                        sightings.listedResources().stream().map(CallPlanner::listedRead))
                .<MiningCall>flatMap(calls -> calls)
                .filter(this::ticked)
                .toList();
    }

    private Stream<ToolArguments> callableTools() {
        return catalog.tools().stream().filter(tool -> gate.mayCall(tool.tool()));
    }

    private Stream<McpResourceDefinition> readableResources() {
        return catalog.inventory().resources().stream().filter(gate::mayRead);
    }

    private Stream<McpPromptDefinition> promptsToGet() {
        return catalog.inventory().prompts().stream().filter(gate::mayGet);
    }

    private Stream<TemplateArguments> templatesToExpand() {
        return catalog.templates().stream().filter(template -> gate.mayExpand(template.template()));
    }

    private boolean ticked(MiningCall call) {
        return !(call instanceof MiningCall.ResourceRead read) || gate.mayRead(read.uri());
    }

    private static Stream<MiningCall> fedToolCalls(ToolArguments tool, IdentitySightings sightings) {
        return tool.slots().stream().flatMap(slot -> sightings.feedableFor(slot).stream()
                .map(sighting -> new MiningCall.ToolCall(tool.tool(),
                        Map.of(slot.name(), slot.render(sighting.value())), sent(slot, sighting))));
    }

    private static Stream<MiningCall> fedTemplateReads(TemplateArguments template, IdentitySightings sightings) {
        return template.slots().stream().flatMap(slot -> sightings.feedableFor(slot).stream()
                .map(sighting -> new MiningCall.ResourceRead(UriTemplateExpansion.expandWith(
                        template.uriTemplate(), Map.of(slot.name(), sighting.value())), sent(slot, sighting))));
    }

    private static MiningCall.ResourceRead listedRead(String uri) {
        return new MiningCall.ResourceRead(uri, Optional.of(new SentValue(ListedResources.URI, uri)));
    }

    private static Optional<SentValue> sent(ArgumentSlot slot, Sighting sighting) {
        return Optional.of(new SentValue(slot.name(), sighting.value()));
    }
}
