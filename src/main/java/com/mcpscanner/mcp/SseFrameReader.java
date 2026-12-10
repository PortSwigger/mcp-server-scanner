package com.mcpscanner.mcp;

import java.io.IOException;
import java.io.InputStream;
import java.io.Reader;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Objects;
import java.util.function.Supplier;

public final class SseFrameReader {

    public record Limits(long maxLineUnits, long maxFrameUnits, String frameOverflow,
                         long maxTotalUnits, String totalOverflow) {
        public Limits(long maxFrameUnits, String frameOverflow, long maxTotalUnits, String totalOverflow) {
            this(maxFrameUnits, maxFrameUnits, frameOverflow, maxTotalUnits, totalOverflow);
        }

        public static Limits perFrame(long maxFrameUnits, String frameOverflow) {
            return new Limits(maxFrameUnits, frameOverflow, Long.MAX_VALUE, frameOverflow);
        }
    }

    private interface FrameBuffer {
        void append(int unit);

        String text();
    }

    private interface FrameRecorder {
        FrameRecorder NONE = new FrameRecorder() {
        };

        default void restart() {
        }

        default void record(int unit) {
        }

        default void dropLeadingLineFeed() {
        }

        default boolean absorbsArrivedLineFeed() {
            return false;
        }

        default byte[] bytes() {
            return new byte[0];
        }
    }

    private final BufferedUnits source;
    private final Supplier<FrameBuffer> buffers;
    private final Limits limits;
    private final FrameRecorder recorder;
    private boolean skipLineFeed;
    private long totalUnits;

    private SseFrameReader(BufferedUnits source, Supplier<FrameBuffer> buffers, Limits limits, FrameRecorder recorder) {
        this.source = source;
        this.buffers = buffers;
        this.limits = Objects.requireNonNull(limits, "limits");
        this.recorder = recorder;
    }

    public static SseFrameReader over(InputStream stream, Limits limits) {
        return new SseFrameReader(new ByteUnits(stream), ByteFrameBuffer::new, limits, FrameRecorder.NONE);
    }

    public static SseFrameReader over(Reader reader, Limits limits) {
        return new SseFrameReader(new CharUnits(reader), CharFrameBuffer::new, limits, FrameRecorder.NONE);
    }

    public static SseFrameReader capturing(InputStream stream, Limits limits) {
        return new SseFrameReader(new ByteUnits(stream), ByteFrameBuffer::new, limits, new RecordedBytes());
    }

    public RawSseFrame nextRawFrame() throws IOException {
        String text = nextFrame();
        return text == null ? null : new RawSseFrame(text, recorder.bytes());
    }

    public String nextFrame() throws IOException {
        recorder.restart();
        FrameBuffer frame = buffers.get();
        long frameUnits = 0;
        long lineUnits = 0;
        int unit;
        while ((unit = readUnit(budget(frameUnits))) != -1) {
            boolean lineEnd = unit == '\r' || unit == '\n';
            frame.append(lineEnd ? '\n' : unit);
            countUnit(++frameUnits, lineEnd ? 0 : ++lineUnits);
            if (lineEnd) {
                skipLineFeed = unit == '\r';
                if (lineUnits == 0) {
                    skipLineFeed = skipLineFeed && !absorbedArrivedLineFeed();
                    return frame.text();
                }
                lineUnits = 0;
            }
        }
        return null;
    }

    public InputStream remainder(InputStream original) {
        return new RemainderStream(original);
    }

    private int readUnit(long budget) throws IOException {
        int unit = recordedUnit(budget);
        if (skipLineFeed) {
            skipLineFeed = false;
            if (unit == '\n') {
                recorder.dropLeadingLineFeed();
                unit = recordedUnit(budget);
            }
        }
        return unit;
    }

    private int recordedUnit(long budget) throws IOException {
        int unit = source.read(budget);
        if (unit != -1) {
            recorder.record(unit);
        }
        return unit;
    }

    private boolean absorbedArrivedLineFeed() throws IOException {
        if (!recorder.absorbsArrivedLineFeed() || !source.arrived() || source.peek() != '\n') {
            return false;
        }
        recorder.record(source.read(1));
        return true;
    }

    private long budget(long frameUnits) {
        long remaining = Math.min(limits.maxFrameUnits() - frameUnits, limits.maxTotalUnits() - totalUnits);
        return remaining == Long.MAX_VALUE ? remaining : remaining + 1;
    }

    private void countUnit(long frameUnits, long lineUnits) throws IOException {
        if (++totalUnits > limits.maxTotalUnits()) {
            throw new IOException(limits.totalOverflow());
        }
        if (frameUnits > limits.maxFrameUnits() || lineUnits > limits.maxLineUnits()) {
            throw new IOException(limits.frameOverflow());
        }
    }

    private final class RemainderStream extends InputStream {
        private final InputStream original;

        private RemainderStream(InputStream original) {
            this.original = original;
        }

        @Override
        public int read() throws IOException {
            return readUnit(1);
        }

        @Override
        public int read(byte[] bytes, int offset, int length) throws IOException {
            Objects.checkFromIndexSize(offset, length, bytes.length);
            if (length == 0) {
                return 0;
            }
            if (!skipLineFeed) {
                return source.drain(original, bytes, offset, length);
            }
            int first = readUnit(1);
            if (first == -1) {
                return -1;
            }
            bytes[offset] = (byte) first;
            return 1;
        }

        @Override
        public int available() throws IOException {
            return source.buffered() + original.available();
        }

        @Override
        public void close() throws IOException {
            original.close();
        }
    }

    private abstract static class BufferedUnits {
        static final int BUFFER_UNITS = 8192;

        private int position;
        private int limit;

        final int read(long budget) throws IOException {
            return position < limit || fill(budget) ? unitAt(position++) : -1;
        }

        final int peek() throws IOException {
            return position < limit || fill(1) ? unitAt(position) : -1;
        }

        final boolean arrived() throws IOException {
            return position < limit || ready();
        }

        final int buffered() {
            return limit - position;
        }

        final int drain(InputStream original, byte[] bytes, int offset, int length) throws IOException {
            if (position == limit) {
                return original.read(bytes, offset, length);
            }
            int drained = Math.min(length, limit - position);
            copyTo(position, bytes, offset, drained);
            position += drained;
            return drained;
        }

        private boolean fill(long budget) throws IOException {
            position = 0;
            limit = Math.max(0, readInto((int) Math.min(BUFFER_UNITS, Math.max(1, budget))));
            return limit > 0;
        }

        abstract int readInto(int length) throws IOException;

        abstract int unitAt(int index);

        abstract boolean ready() throws IOException;

        abstract void copyTo(int from, byte[] bytes, int offset, int length);
    }

    private static final class ByteUnits extends BufferedUnits {
        private final InputStream stream;
        private final byte[] buffer = new byte[BUFFER_UNITS];

        private ByteUnits(InputStream stream) {
            this.stream = stream;
        }

        @Override
        int readInto(int length) throws IOException {
            return stream.read(buffer, 0, length);
        }

        @Override
        int unitAt(int index) {
            return buffer[index] & 0xff;
        }

        @Override
        boolean ready() throws IOException {
            return stream.available() > 0;
        }

        @Override
        void copyTo(int from, byte[] bytes, int offset, int length) {
            System.arraycopy(buffer, from, bytes, offset, length);
        }
    }

    private static final class CharUnits extends BufferedUnits {
        private final Reader reader;
        private final char[] buffer = new char[BUFFER_UNITS];

        private CharUnits(Reader reader) {
            this.reader = reader;
        }

        @Override
        int readInto(int length) throws IOException {
            return reader.read(buffer, 0, length);
        }

        @Override
        int unitAt(int index) {
            return buffer[index];
        }

        @Override
        boolean ready() throws IOException {
            return reader.ready();
        }

        @Override
        void copyTo(int from, byte[] bytes, int offset, int length) {
            throw new IllegalStateException("A character source has no byte remainder");
        }
    }

    private static final class GrowingBytes {
        private byte[] bytes = new byte[256];
        private int size;

        void append(int unit) {
            if (size == bytes.length) {
                bytes = Arrays.copyOf(bytes, size * 2);
            }
            bytes[size++] = (byte) unit;
        }

        void reset() {
            size = 0;
        }

        int size() {
            return size;
        }

        byte[] copy() {
            return Arrays.copyOf(bytes, size);
        }

        String text() {
            return new String(bytes, 0, size, StandardCharsets.UTF_8);
        }
    }

    private static final class RecordedBytes implements FrameRecorder {
        private final GrowingBytes recorded = new GrowingBytes();

        @Override
        public void restart() {
            recorded.reset();
        }

        @Override
        public void record(int unit) {
            recorded.append(unit);
        }

        @Override
        public void dropLeadingLineFeed() {
            if (recorded.size() == 1) {
                recorded.reset();
            }
        }

        @Override
        public boolean absorbsArrivedLineFeed() {
            return true;
        }

        @Override
        public byte[] bytes() {
            return recorded.copy();
        }
    }

    private static final class ByteFrameBuffer implements FrameBuffer {
        private final GrowingBytes bytes = new GrowingBytes();

        @Override
        public void append(int unit) {
            bytes.append(unit);
        }

        @Override
        public String text() {
            return bytes.text();
        }
    }

    private static final class CharFrameBuffer implements FrameBuffer {
        private final StringBuilder chars = new StringBuilder();

        @Override
        public void append(int unit) {
            chars.append((char) unit);
        }

        @Override
        public String text() {
            return chars.toString();
        }
    }
}
