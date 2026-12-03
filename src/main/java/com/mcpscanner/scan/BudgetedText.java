package com.mcpscanner.scan;

final class BudgetedText implements CharSequence {

    static final class Exhausted extends RuntimeException {
        Exhausted() {
            super("the match read more characters than its budget", null, false, false);
        }
    }

    private final String text;
    private final long[] reads;
    private final long budget;

    BudgetedText(String text, long budget) {
        this(text, new long[1], budget);
    }

    private BudgetedText(String text, long[] reads, long budget) {
        this.text = text;
        this.reads = reads;
        this.budget = budget;
    }

    @Override
    public char charAt(int index) {
        if (++reads[0] > budget) {
            throw new Exhausted();
        }
        return text.charAt(index);
    }

    @Override
    public int length() {
        return text.length();
    }

    @Override
    public CharSequence subSequence(int start, int end) {
        return new BudgetedText(text.substring(start, end), reads, budget);
    }

    @Override
    public String toString() {
        return text;
    }
}
