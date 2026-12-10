package com.mcpscanner.logging;

import com.mcpscanner.logging.McpEventLog.LogEntry;

import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

public final class RetainedLogEntries {

    public static final int LINES = 10_000;
    public static final long CHARACTERS = 2_000_000L;

    private enum Retention { DISPOSABLE, ROUTINE, KEPT }

    private final int capacity;
    private final int keptCapacity;
    private final long characterBudget;
    private final Map<Long, LogEntry> entriesInOrder = new LinkedHashMap<>();
    private final Map<Retention, Deque<Long>> sequencesByRetention = new EnumMap<>(Retention.class);
    private long nextSequence;
    private long characters;

    public RetainedLogEntries() {
        this(LINES, CHARACTERS);
    }

    public RetainedLogEntries(int capacity, long characterBudget) {
        this.capacity = capacity;
        this.keptCapacity = capacity / 2;
        this.characterBudget = characterBudget;
        for (Retention retention : Retention.values()) {
            sequencesByRetention.put(retention, new ArrayDeque<>());
        }
    }

    public List<LogEntry> add(LogEntry entry) {
        long sequence = nextSequence++;
        entriesInOrder.put(sequence, entry);
        characters += sizeOf(entry);
        sequencesByRetention.get(retentionOf(entry)).addLast(sequence);
        List<LogEntry> evicted = new ArrayList<>();
        while (overBudget()) {
            evicted.add(evict());
        }
        return evicted;
    }

    public List<LogEntry> snapshot() {
        return List.copyOf(entriesInOrder.values());
    }

    public void clear() {
        entriesInOrder.clear();
        sequencesByRetention.values().forEach(Deque::clear);
        characters = 0;
    }

    private boolean overBudget() {
        return !entriesInOrder.isEmpty() && (entriesInOrder.size() > capacity || characters > characterBudget);
    }

    private LogEntry evict() {
        LogEntry evicted = entriesInOrder.remove(sequencesByRetention.get(victim()).removeFirst());
        characters -= sizeOf(evicted);
        return evicted;
    }

    private Retention victim() {
        if (count(Retention.DISPOSABLE) > 0) {
            return Retention.DISPOSABLE;
        }
        if (count(Retention.KEPT) > keptCapacity || count(Retention.ROUTINE) == 0) {
            return Retention.KEPT;
        }
        return Retention.ROUTINE;
    }

    private int count(Retention retention) {
        return sequencesByRetention.get(retention).size();
    }

    private static int sizeOf(LogEntry entry) {
        return Objects.toString(entry.message(), "").length();
    }

    private static Retention retentionOf(LogEntry entry) {
        if (entry.level() == McpEventLog.Level.DEBUG) {
            return Retention.DISPOSABLE;
        }
        return entry.kept() ? Retention.KEPT : Retention.ROUTINE;
    }
}
