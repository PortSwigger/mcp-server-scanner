package com.mcpscanner.scan;

record GenerationLimits(int longestString, int mostItems) {

    static final GenerationLimits CLAMPED = new GenerationLimits(1_024, 16);
    static final GenerationLimits MINIMAL = new GenerationLimits(0, 1);
    static final int LARGEST_ARGUMENTS = 16 * 1_024;
    static final int MOST_VALUES = 128;
    static final int MOST_WITHHELD_FIELD_PROBES = 32;

    GenerationLimits withinEachOf(int items) {
        return new GenerationLimits(longestString, Math.max(1, mostItems / items));
    }
}
