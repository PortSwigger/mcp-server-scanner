package com.mcpscanner.proxy;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

final class EventDataLines {

    private static final Pattern DATA_LINE = Pattern.compile("(?m)^data: ?(.*)$");
    private static final String DATA_LINE_JOIN = "\n";

    private final String event;
    private final List<Line> lines;

    private EventDataLines(String event, List<Line> lines) {
        this.event = event;
        this.lines = lines;
    }

    static EventDataLines of(String event) {
        List<Line> lines = new ArrayList<>();
        Matcher matcher = DATA_LINE.matcher(event);
        int dataOffset = 0;
        while (matcher.find()) {
            lines.add(new Line(matcher.start(1), matcher.end(1), dataOffset));
            dataOffset += matcher.end(1) - matcher.start(1) + DATA_LINE_JOIN.length();
        }
        return new EventDataLines(event, lines);
    }

    String data() {
        return lines.stream().map(line -> event.substring(line.start(), line.end()))
                .collect(Collectors.joining(DATA_LINE_JOIN));
    }

    String replacingData(int start, int end, String replacement) {
        return lines.stream().filter(line -> line.holds(start, end)).findFirst()
                .map(line -> event.substring(0, line.eventOffset(start)) + replacement
                        + event.substring(line.eventOffset(end)))
                .orElse(event);
    }

    private record Line(int start, int end, int dataOffset) {

        boolean holds(int dataStart, int dataEnd) {
            return dataStart >= dataOffset && dataEnd <= dataOffset + end - start;
        }

        int eventOffset(int dataPosition) {
            return start + dataPosition - dataOffset;
        }
    }
}
