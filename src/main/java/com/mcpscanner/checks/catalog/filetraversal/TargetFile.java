package com.mcpscanner.checks.catalog.filetraversal;

import com.mcpscanner.checks.shared.text.LiteralGate;

import java.util.List;
import java.util.Optional;
import java.util.regex.MatchResult;
import java.util.regex.Pattern;
import java.util.stream.Stream;

enum TargetFile {
    PASSWD("passwd", List.of("etc"), "Unix password file",
            List.of(signature("(?m)^[ \\t]*(?:\\d+[ \\t:|]+)?root:[^:\\r\\n]*:0:0:[^:\\r\\n]*:[^:\\r\\n]*:[^:\\r\\n]+$",
                    "root:")),
            Optional.of(signature("(?<![A-Za-z0-9])root:[^:\\s\"']{0,32}:0:0(?=[:\\s\"'\\\\]|$)", "root:"))),
    WIN_INI("win.ini", List.of("windows", "winnt"), "Windows win.ini",
            List.of(signature("(?im)^[ \\t]*\\[(?:fonts|extensions|mci extensions)\\][ \\t]*$",
                    "[fonts]", "[extensions]", "[mci extensions]")),
            Optional.empty()),
    GIT_CONFIG("config", List.of(".git"), "Git repository configuration",
            List.of(signature("(?im)^[ \\t]*\\[core\\][ \\t]*$", "[core]"),
                    signature("(?im)^[ \\t]*repositoryformatversion[ \\t]*=[ \\t]*[01][ \\t]*$",
                            "repositoryformatversion")),
            Optional.empty());

    private final String fileName;
    private final List<String> parentDirectories;
    private final String label;
    private final List<LiteralGate> fullSignature;
    private final Optional<LiteralGate> partialSignature;

    TargetFile(String fileName, List<String> parentDirectories, String label, List<LiteralGate> fullSignature,
               Optional<LiteralGate> partialSignature) {
        this.fileName = fileName;
        this.parentDirectories = parentDirectories;
        this.label = label;
        this.fullSignature = fullSignature;
        this.partialSignature = partialSignature;
    }

    String fileName() {
        return fileName;
    }

    int parentDirectoryStart(String lowerCaseValue, int fileNameStart) {
        return parentDirectories.stream()
                .mapToInt(directory -> lowerCaseValue.lastIndexOf(directory, fileNameStart))
                .max()
                .orElse(-1);
    }

    boolean repositoryMetadata() {
        return this == GIT_CONFIG;
    }

    String label() {
        return label;
    }

    Disclosure disclosureIn(List<String> texts) {
        Disclosure strongest = Disclosure.NONE;
        for (String text : texts) {
            strongest = strongest.strongest(disclosureIn(text));
        }
        return strongest;
    }

    List<String> proofsIn(List<String> texts) {
        return texts.stream()
                .flatMap(text -> Stream.concat(fullSignature.stream(), partialSignature.stream())
                        .flatMap(signature -> signature.results(text).map(MatchResult::group)))
                .map(String::strip)
                .filter(proof -> !proof.isEmpty())
                .distinct()
                .toList();
    }

    private static LiteralGate signature(String regex, String... literals) {
        return LiteralGate.containing(Pattern.compile(regex), literals);
    }

    private Disclosure disclosureIn(String text) {
        if (fullSignature.stream().allMatch(signature -> signature.foundIn(text))) {
            return Disclosure.FULL;
        }
        return partialSignature.filter(signature -> signature.foundIn(text))
                .map(signature -> Disclosure.PARTIAL)
                .orElse(Disclosure.NONE);
    }
}
