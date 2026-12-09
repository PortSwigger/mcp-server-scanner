package com.mcpscanner.checks.shared.session;

import java.security.SecureRandom;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.LongStream;

record CounterIds(String prefix, int digits, long lowest, long highest) {

    static final long MARGIN = 10_000;
    private static final Pattern COUNTER = Pattern.compile("((?:.*[^0-9])?)([0-9]+)");
    private static final int MAX_DIGITS = 18;
    private static final int DRAWS = 64;
    private static final SecureRandom RANDOM = new SecureRandom();

    static Optional<CounterIds> of(List<String> issued) {
        List<Matcher> parts = issued.stream().map(COUNTER::matcher).filter(Matcher::matches).toList();
        if (parts.size() != issued.size() || parts.isEmpty()) {
            return Optional.empty();
        }
        String prefix = parts.get(0).group(1);
        int digits = parts.get(0).group(2).length();
        boolean counter = digits <= MAX_DIGITS && parts.stream()
                .allMatch(part -> part.group(1).equals(prefix) && part.group(2).length() == digits);
        if (!counter) {
            return Optional.empty();
        }
        LongStream numbers = parts.stream().mapToLong(part -> Long.parseLong(part.group(2)));
        long[] values = numbers.toArray();
        return Optional.of(new CounterIds(prefix, digits, LongStream.of(values).min().orElseThrow(),
                LongStream.of(values).max().orElseThrow()));
    }

    Optional<String> farFromIssued() {
        long space = (long) Math.pow(10, digits);
        return LongStream.range(0, DRAWS).map(draw -> Math.floorMod(RANDOM.nextLong(), space))
                .filter(this::far).boxed().findFirst()
                .map(number -> prefix + String.format("%0" + digits + "d", number));
    }

    private boolean far(long number) {
        return number < lowest - MARGIN || number > highest + MARGIN;
    }
}
