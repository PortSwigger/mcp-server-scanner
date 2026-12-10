package com.mcpscanner.mcp;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.io.StringReader;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SseFrameReaderBulkTest {

    private static final SseFrameReader.Limits GENEROUS =
            SseFrameReader.Limits.perFrame(8 * 1024 * 1024, "frame too large");
    private static final String BIG = "x".repeat(20_000);
    private static final String WIRE = "﻿data: bom\n\n"
            + "event: a\r\ndata: 1\r\ndata: 2\r\n\r\n"
            + "data: lf\n\n"
            + ": comment\r\rdata: cr\r\r"
            + "id: 9\nevent: message\ndata: {\"a\":\ndata: 1}\n\n"
            + "data: " + BIG + "\r\n\r\n"
            + "data: é\n\r"
            + "data: cut " + BIG;
    private static final List<String> FRAMES = List.of(
            "﻿data: bom\n\n",
            "event: a\ndata: 1\ndata: 2\n\n",
            "data: lf\n\n",
            ": comment\n\n",
            "data: cr\n\n",
            "id: 9\nevent: message\ndata: {\"a\":\ndata: 1}\n\n",
            "data: " + BIG + "\n\n",
            "data: é\n\n");

    @ParameterizedTest
    @ValueSource(ints = {1, 2, 3, 7, 4095, 4096, 4097, 8191, 8192, 8193, 1 << 20})
    void readsTheSameFramesWhereverTheWireSplitsThem(int chunk) throws IOException {
        assertThat(frames(SseFrameReader.over(new Chunked(bytes(WIRE), chunk), GENEROUS))).isEqualTo(FRAMES);
        assertThat(frames(SseFrameReader.over(new ChunkedReader(WIRE, chunk), GENEROUS))).isEqualTo(FRAMES);
    }

    @ParameterizedTest
    @ValueSource(ints = {1, 3, 8192, 1 << 20})
    void capturesEachFramesBytesExactlyWhereverTheWireSplitsThem(int chunk) throws IOException {
        SseFrameReader reader = SseFrameReader.capturing(new Chunked(bytes(WIRE), chunk), GENEROUS);
        StringBuilder raw = new StringBuilder();
        List<String> texts = new ArrayList<>();
        for (RawSseFrame frame = reader.nextRawFrame(); frame != null; frame = reader.nextRawFrame()) {
            raw.append(new String(frame.bytes(), StandardCharsets.UTF_8));
            texts.add(frame.text());
        }

        assertThat(texts).isEqualTo(FRAMES);
        assertThat(raw.toString()).isEqualTo(WIRE.substring(0, WIRE.indexOf("data: cut")));
    }

    @Test
    void theRemainderStartsRightAfterTheFrameEvenWhenTheReaderReadAhead() throws IOException {
        InputStream wire = new Chunked(bytes("event: endpoint\r\ndata: /m\r\n\r\n" + "data: " + BIG + "\n\n"), 1 << 20);
        SseFrameReader endpoint = SseFrameReader.over(wire, GENEROUS);
        endpoint.nextFrame();

        assertThat(new String(endpoint.remainder(wire).readAllBytes(), StandardCharsets.UTF_8))
                .isEqualTo("data: " + BIG + "\n\n");
    }

    @Test
    void aFrameOverItsCapArrivingInOneBlockIsRejectedAfterReadingAtMostOneUnitPastTheCap() {
        Chunked source = new Chunked(bytes("data: " + BIG + "\n\n"), 1 << 20);
        SseFrameReader reader = SseFrameReader.over(source, SseFrameReader.Limits.perFrame(1024, "frame too large"));

        assertThatThrownBy(reader::nextFrame).isInstanceOf(IOException.class).hasMessage("frame too large");
        assertThat(source.served).isLessThanOrEqualTo(1025);
    }

    @Test
    void aStreamOverItsTotalCapArrivingInOneBlockIsRejected() {
        SseFrameReader reader = SseFrameReader.over(new Chunked(bytes("data: 1\n\n".repeat(1000)), 1 << 20),
                new SseFrameReader.Limits(1024, "frame too large", 5000, "stream too large"));

        assertThatThrownBy(() -> frames(reader)).isInstanceOf(IOException.class).hasMessage("stream too large");
    }

    @Test
    void aThreeMegabyteFrameIsReadInBulkNotOneUnitAtATime() throws IOException {
        String frame = "data: " + "y".repeat(3 * 1024 * 1024) + "\n\n";
        Chunked stream = new Chunked(bytes(frame), Integer.MAX_VALUE);
        ChunkedReader reader = new ChunkedReader(frame, Integer.MAX_VALUE);
        Chunked captured = new Chunked(bytes(frame), Integer.MAX_VALUE);

        assertThat(SseFrameReader.over(stream, GENEROUS).nextFrame()).hasSize(frame.length());
        assertThat(SseFrameReader.over(reader, GENEROUS).nextFrame()).hasSize(frame.length());
        assertThat(SseFrameReader.capturing(captured, GENEROUS).nextRawFrame().bytes()).hasSize(frame.length());

        for (Counted source : List.of(stream, reader, captured)) {
            assertThat(source.singleUnitReads()).isLessThanOrEqualTo(2);
            assertThat(source.bulkReads()).isLessThanOrEqualTo(frame.length() / 1024);
        }
    }

    private static List<String> frames(SseFrameReader reader) throws IOException {
        List<String> frames = new ArrayList<>();
        for (String frame = reader.nextFrame(); frame != null; frame = reader.nextFrame()) {
            frames.add(frame);
        }
        return frames;
    }

    private static byte[] bytes(String text) {
        return text.getBytes(StandardCharsets.UTF_8);
    }

    private interface Counted {
        int singleUnitReads();

        int bulkReads();
    }

    private static final class Chunked extends InputStream implements Counted {
        private final ByteArrayInputStream bytes;
        private final int chunk;
        private int single;
        private int bulk;
        private int served;

        private Chunked(byte[] bytes, int chunk) {
            this.bytes = new ByteArrayInputStream(bytes);
            this.chunk = chunk;
        }

        @Override
        public int read() {
            single++;
            int unit = bytes.read();
            served += unit == -1 ? 0 : 1;
            return unit;
        }

        @Override
        public int read(byte[] target, int offset, int length) {
            bulk++;
            int read = bytes.read(target, offset, Math.min(length, chunk));
            served += Math.max(read, 0);
            return read;
        }

        @Override
        public int available() {
            return Math.min(bytes.available(), chunk);
        }

        @Override
        public int singleUnitReads() {
            return single;
        }

        @Override
        public int bulkReads() {
            return bulk;
        }
    }

    private static final class ChunkedReader extends Reader implements Counted {
        private final StringReader chars;
        private final int chunk;
        private int single;
        private int bulk;

        private ChunkedReader(String text, int chunk) {
            this.chars = new StringReader(text);
            this.chunk = chunk;
        }

        @Override
        public int read() throws IOException {
            single++;
            return chars.read();
        }

        @Override
        public int read(char[] target, int offset, int length) throws IOException {
            bulk++;
            return chars.read(target, offset, Math.min(length, chunk));
        }

        @Override
        public void close() {
            chars.close();
        }

        @Override
        public int singleUnitReads() {
            return single;
        }

        @Override
        public int bulkReads() {
            return bulk;
        }
    }
}
