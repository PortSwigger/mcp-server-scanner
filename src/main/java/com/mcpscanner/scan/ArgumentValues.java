package com.mcpscanner.scan;

import java.util.Collection;
import java.util.Map;

final class ArgumentValues {

    private ArgumentValues() {}

    static int count(Object value) {
        if (value instanceof Map<?, ?> object) {
            return countEach(object.values());
        }
        if (value instanceof Collection<?> array) {
            return countEach(array);
        }
        return 1;
    }

    private static int countEach(Collection<?> members) {
        return Math.max(1, members.stream().mapToInt(ArgumentValues::count).sum());
    }
}
