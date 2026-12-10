package com.mcpscanner.checks.catalog.downstreamrouteescape;

import com.mcpscanner.checks.shared.text.LiteralGate;

import java.util.regex.MatchResult;
import java.util.regex.Pattern;

final class TimingValues {

    private static final LiteralGate NUMBER_FIELD = LiteralGate.startingWith(Pattern.compile(
            "(\\\\?\"([A-Za-z_]*+)\\\\?\"\\s*+:\\s*+)-?\\d++(?:\\.\\d++)?"), "\"", "\\\"");
    private static final Pattern TIMING_NAME =
            Pattern.compile("[Tt]ime|[Dd]uration|[Ee]lapsed|[Ll]atency|[Uu]ptime|[Tt]ook|Ms|_ms");

    String mask(String signature) {
        return NUMBER_FIELD.replaceAll(signature, TimingValues::masked);
    }

    private static String masked(MatchResult field) {
        return TIMING_NAME.matcher(field.group(2)).find() ? field.group(1) + "0" : field.group();
    }
}
