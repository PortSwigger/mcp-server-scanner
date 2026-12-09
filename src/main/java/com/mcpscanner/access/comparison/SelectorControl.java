package com.mcpscanner.access.comparison;

import burp.api.montoya.http.message.requests.HttpRequest;
import com.mcpscanner.mcp.Leaf;
import com.mcpscanner.checks.api.crossidentity.OperationSeed;
import com.mcpscanner.checks.api.crossidentity.ProbeKit;

import java.util.Map;
import java.util.Optional;
import java.util.stream.Stream;

final class SelectorControl {

    private static final int MAX_CANDIDATES = 6;

    private final ProbeKit kit;

    SelectorControl(ProbeKit kit) {
        this.kit = kit;
    }

    Optional<Leaf> find(HttpRequest ownerRequest, Map<String, String> references) {
        OperationSeed seed = kit.seed();
        return ownedSelectors(seed, references)
                .limit(MAX_CANDIDATES)
                .filter(leaf -> !kit.reply(control(ownerRequest, leaf)).success())
                .findFirst();
    }

    static Stream<Leaf> ownedSelectors(OperationSeed seed, Map<String, String> references) {
        return seed.selectorCandidates().stream().filter(leaf -> carriesOwnedReference(leaf, references));
    }

    private static boolean carriesOwnedReference(Leaf leaf, Map<String, String> references) {
        return leaf.resourceUri() ? references.containsValue(leaf.text())
                : references.entrySet().stream().anyMatch(reference -> carries(leaf, reference));
    }

    private static boolean carries(Leaf leaf, Map.Entry<String, String> reference) {
        return leaf.named(reference.getKey()) && leaf.text().equals(reference.getValue());
    }

    HttpRequest control(HttpRequest request, Leaf selector) {
        return kit.seed().withLeaves(request, Map.of(selector, kit.absent().sameShapeAs(selector)));
    }
}
