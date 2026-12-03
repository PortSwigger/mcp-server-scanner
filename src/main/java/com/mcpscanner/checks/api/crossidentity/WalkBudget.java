package com.mcpscanner.checks.api.crossidentity;

final class WalkBudget {

    private static final int MAX_LEAVES = 20_000;
    private static final long MAX_PATH_CHARACTERS = 2_000_000;

    private int leaves;
    private long pathCharacters;

    boolean spendPath(String path) {
        pathCharacters += path.length();
        return within();
    }

    boolean spendLeaf() {
        leaves++;
        return within();
    }

    boolean within() {
        return leaves <= MAX_LEAVES && pathCharacters <= MAX_PATH_CHARACTERS;
    }
}
