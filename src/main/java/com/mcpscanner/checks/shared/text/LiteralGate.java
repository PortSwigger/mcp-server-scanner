package com.mcpscanner.checks.shared.text;

import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.function.Function;
import java.util.regex.MatchResult;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

public final class LiteralGate {

    private static final char LAST_ASCII = 0x7F;

    private final Pattern pattern;
    private final List<String> literals;
    private final boolean matchesStartAtALiteral;
    private final boolean foldsCase;

    private LiteralGate(Pattern pattern, List<String> literals, boolean matchesStartAtALiteral) {
        literals.forEach(LiteralGate::requireLowerCaseAscii);
        this.pattern = pattern;
        this.literals = literals;
        this.matchesStartAtALiteral = matchesStartAtALiteral;
        this.foldsCase = literals.stream().anyMatch(literal -> literal.chars().anyMatch(Character::isLetter));
    }

    public static LiteralGate startingWith(Pattern pattern, String... literals) {
        return new LiteralGate(pattern, List.of(literals), true);
    }

    public static LiteralGate containing(Pattern pattern, String... literals) {
        return new LiteralGate(pattern, List.of(literals), false);
    }

    public boolean foundIn(String text) {
        String folded = folded(text);
        return matchesStartAtALiteral ? new Candidates(text, folded).next(0).isPresent()
                : containsALiteral(folded) && pattern.matcher(text).find();
    }

    public Stream<MatchResult> results(String text) {
        return containsALiteral(folded(text)) ? pattern.matcher(text).results() : Stream.empty();
    }

    public String replaceAll(String text, Function<MatchResult, String> replacement) {
        if (!matchesStartAtALiteral) {
            throw new IllegalStateException("Only a gate on where matches start can replace them");
        }
        Candidates candidates = new Candidates(text, folded(text));
        StringBuilder replaced = new StringBuilder(text.length());
        int copied = 0;
        for (Optional<MatchResult> match = candidates.next(0); match.isPresent();
             match = candidates.next(Math.max(match.get().end(), match.get().start() + 1))) {
            replaced.append(text, copied, match.get().start()).append(replacement.apply(match.get()));
            copied = match.get().end();
        }
        return replaced.append(text, copied, text.length()).toString();
    }

    private String folded(String text) {
        return foldsCase ? AsciiFold.lowerCase(text) : text;
    }

    private boolean containsALiteral(String folded) {
        return literals.stream().anyMatch(folded::contains);
    }

    private static void requireLowerCaseAscii(String literal) {
        boolean printableAscii = literal.chars().allMatch(character -> character >= ' ' && character < LAST_ASCII);
        if (literal.isEmpty() || !printableAscii || !literal.equals(literal.toLowerCase(Locale.ROOT))) {
            throw new IllegalArgumentException("A gate literal must be non-empty lower-case printable ASCII: "
                    + literal);
        }
    }

    private final class Candidates {

        private static final int NOT_SEARCHED = -2;
        private static final int ABSENT = -1;

        private final String folded;
        private final Matcher matcher;
        private final int[] nextAt;

        Candidates(String text, String folded) {
            this.folded = folded;
            this.matcher = pattern.matcher(text).useTransparentBounds(true).useAnchoringBounds(false);
            this.nextAt = new int[literals.size()];
            Arrays.fill(nextAt, NOT_SEARCHED);
        }

        Optional<MatchResult> next(int from) {
            for (int at = nextLiteral(from); at >= 0; at = nextLiteral(at + 1)) {
                if (matcher.region(at, folded.length()).lookingAt()) {
                    return Optional.of(matcher.toMatchResult());
                }
            }
            return Optional.empty();
        }

        private int nextLiteral(int from) {
            int nearest = ABSENT;
            for (int index = 0; index < nextAt.length; index++) {
                if (nextAt[index] != ABSENT && nextAt[index] < from) {
                    nextAt[index] = folded.indexOf(literals.get(index), from);
                }
                if (nextAt[index] >= 0 && (nearest == ABSENT || nextAt[index] < nearest)) {
                    nearest = nextAt[index];
                }
            }
            return nearest;
        }
    }
}
