package com.mcpscanner.logging;

import com.mcpscanner.logging.McpEventLog.LogEntry;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.EnumMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;

public final class RetainedLogEntries {

    private enum Retention { DISPOSABLE, ROUTINE, KEPT }

    private final int capacity;
    private final int keptCapacity;
    private final Map<Long, LogEntry> entriesInOrder = new LinkedHashMap<>();
    private final Map<Retention, Deque<Long>> sequencesByRetention = new EnumMap<>(Retention.class);
    private long nextSequence;

    public RetainedLogEntries(int capacity) {
        this.capacity = capacity;
        this.keptCapacity = capacity / 2;
        for (Retention retention : Retention.values()) {
            sequencesByRetention.put(retention, new ArrayDeque<>());
        }
    }

    public Optional<LogEntry> add(LogEntry entry) {
        Optional<LogEntry> evicted = entriesInOrder.size() == capacity ? Optional.of(evict()) : Optional.empty();
        long sequence = nextSequence++;
        entriesInOrder.put(sequence, entry);
        sequencesByRetention.get(retentionOf(entry)).addLast(sequence);
        return evicted;
    }

    public List<LogEntry> snapshot() {
        return List.copyOf(entriesInOrder.values());
    }

    public void clear() {
        entriesInOrder.clear();
        sequencesByRetention.values().forEach(Deque::clear);
    }

    private LogEntry evict() {
        return entriesInOrder.remove(sequencesByRetention.get(victim()).removeFirst());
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

    private static Retention retentionOf(LogEntry entry) {
        if (entry.level() == McpEventLog.Level.DEBUG) {
            return Retention.DISPOSABLE;
        }
        return entry.kept() ? Retention.KEPT : Retention.ROUTINE;
    }
}
