package com.mcpscanner.checks.catalog.downstreamrouteescape;

import java.util.regex.MatchResult;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

final class TimingValues {

    private static final Pattern NUMBER_FIELD = Pattern.compile(
            "(\\\\?\"([A-Za-z_]*+)\\\\?\"\\s*+:\\s*+)-?\\d++(?:\\.\\d++)?");
    private static final Pattern TIMING_NAME =
            Pattern.compile("[Tt]ime|[Dd]uration|[Ee]lapsed|[Ll]atency|[Uu]ptime|[Tt]ook|Ms|_ms");

    String mask(String signature) {
        return NUMBER_FIELD.matcher(signature).replaceAll(TimingValues::masked);
    }

    private static String masked(MatchResult field) {
        String replacement = TIMING_NAME.matcher(field.group(2)).find() ? field.group(1) + "0" : field.group();
        return Matcher.quoteReplacement(replacement);
    }
}
