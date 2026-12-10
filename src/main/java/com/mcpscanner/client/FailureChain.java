package com.mcpscanner.client;

import java.util.Collections;
import java.util.IdentityHashMap;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

final class FailureChain {

    private FailureChain() {
    }

    static List<Throwable> of(Throwable failure) {
        return causesAndSuppressed(failure, Collections.newSetFromMap(new IdentityHashMap<>())).toList();
    }

    private static Stream<Throwable> causesAndSuppressed(Throwable failure, Set<Throwable> visited) {
        if (failure == null || !visited.add(failure)) return Stream.empty();
        Stream<Throwable> suppressed = Stream.of(failure.getSuppressed())
                .flatMap(each -> causesAndSuppressed(each, visited));
        return Stream.concat(Stream.of(failure),
                Stream.concat(suppressed, causesAndSuppressed(failure.getCause(), visited)));
    }
}
