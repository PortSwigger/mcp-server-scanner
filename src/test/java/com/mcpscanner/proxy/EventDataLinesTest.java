package com.mcpscanner.proxy;

import org.junit.jupiter.api.Test;

import static org.assertj.core.api.Assertions.assertThat;

class EventDataLinesTest {

    private static final String EVENT = "id: 5\r\nevent: message\r\ndata: {\"id\":\r\ndata:42,\"result\":{}}\r\n\r\n";

    @Test
    void joinsTheDataLinesAsTheEventStreamDefines() {
        assertThat(EventDataLines.of(EVENT).data()).isEqualTo("{\"id\":\n42,\"result\":{}}");
    }

    @Test
    void replacesDataInsideOneLineKeepingEveryOtherByte() {
        EventDataLines lines = EventDataLines.of(EVENT);
        int start = lines.data().indexOf("42");

        assertThat(lines.replacingData(start, start + 2, "\"caller\""))
                .isEqualTo("id: 5\r\nevent: message\r\ndata: {\"id\":\r\ndata:\"caller\",\"result\":{}}\r\n\r\n");
    }

    @Test
    void leavesTheEventAloneWhenTheReplacedSpanCrossesLines() {
        EventDataLines lines = EventDataLines.of(EVENT);

        assertThat(lines.replacingData(4, 9, "x")).isEqualTo(EVENT);
    }
}
