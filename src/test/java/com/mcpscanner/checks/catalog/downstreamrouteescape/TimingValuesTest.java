package com.mcpscanner.checks.catalog.downstreamrouteescape;

import org.junit.jupiter.api.Test;

import java.time.Duration;
import java.util.Random;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;

class TimingValuesTest {

    private final TimingValues timings = new TimingValues();

    @Test
    void masksTheValueOfAFieldNamedForATime() {
        assertThat(timings.mask("{\"performance\":{\"responseTimeMs\": 64,\"uptime\":12.5,\"took\":3}}"))
                .isEqualTo("{\"performance\":{\"responseTimeMs\": 0,\"uptime\":0,\"took\":0}}");
    }

    @Test
    void masksTimingFieldsInsideEscapedToolText() {
        assertThat(timings.mask("{\\n  \\\"responseTimeMs\\\": 7,\\n  \\\"elapsed_ms\\\": 2\\n}"))
                .isEqualTo("{\\n  \\\"responseTimeMs\\\": 0,\\n  \\\"elapsed_ms\\\": 0\\n}");
    }

    @Test
    void leavesEveryOtherNumberAlone() {
        String reply = "{\"status\":404,\"items\":12,\"count\":3,\"id\":\"wf1\"}";

        assertThat(timings.mask(reply)).isEqualTo(reply);
    }

    @Test
    void masksOnlyTheFieldNamedForATimeAmongOthers() {
        assertThat(timings.mask("{\"count\":4,\"startTime\":99,\"total\":5}"))
                .isEqualTo("{\"count\":4,\"startTime\":0,\"total\":5}");
    }

    @Test
    void aLongFieldNameIsMaskedWellUnderASecond() {
        String hostile = "\"" + "Time".repeat(25_000) + " ";

        assertTimeoutPreemptively(Duration.ofMillis(900), () -> timings.mask(hostile));
    }

    @Test
    void masksExactlyAsTheWholeTextPatternDid() {
        Pattern field = Pattern.compile("(\\\\?\"([A-Za-z_]*+)\\\\?\"\\s*+:\\s*+)-?\\d++(?:\\.\\d++)?");
        Pattern timingName = Pattern.compile("[Tt]ime|[Dd]uration|[Ee]lapsed|[Ll]atency|[Uu]ptime|[Tt]ook|Ms|_ms");
        String[] pieces = {"\"", "\\\"", "Time", "took", "id", ":", " ", "1", "-", ".5", "{", ","};
        Random random = new Random(3);
        for (int sample = 0; sample < 5_000; sample++) {
            StringBuilder text = new StringBuilder();
            for (int length = random.nextInt(16); length > 0; length--) {
                text.append(pieces[random.nextInt(pieces.length)]);
            }
            String expected = field.matcher(text).replaceAll(match -> Matcher.quoteReplacement(
                    timingName.matcher(match.group(2)).find() ? match.group(1) + "0" : match.group()));
            assertThat(timings.mask(text.toString())).as(text.toString()).isEqualTo(expected);
        }
    }
}
