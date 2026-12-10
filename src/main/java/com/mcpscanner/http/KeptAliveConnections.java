package com.mcpscanner.http;

import burp.api.montoya.http.HttpService;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.EnumMap;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import java.util.concurrent.atomic.AtomicLong;

final class KeptAliveConnections {

    static final Duration IDLE_LIMIT = Duration.ofSeconds(1);
    static final int MAX_CONNECTIONS_PER_ORIGIN = 64;

    private final Clock clock;
    private final AtomicLong opened = new AtomicLong();
    private final AtomicLong generation = new AtomicLong();
    private final ConcurrentMap<String, OriginPool> poolByOrigin = new ConcurrentHashMap<>();

    KeptAliveConnections(Clock clock) {
        this.clock = clock;
    }

    Optional<Lease> take(SendPath path, HttpService service, boolean mayRevive) {
        long takenIn = generation.get();
        String origin = OriginConnections.originOf(service);
        OriginPool pool = poolOf(origin);
        synchronized (pool) {
            Deque<IdleConnection> idle = pool.idleOn(path);
            IdleConnection newest = idle.peekFirst();
            boolean fresh = newest != null && newest.freshAt(clock.instant());
            if (fresh || newest != null && mayRevive) {
                idle.pollFirst();
                return Optional.of(new Lease(newest.connectionId(), takenIn, newest.answeredAt(), !fresh));
            }
            if (pool.opened == MAX_CONNECTIONS_PER_ORIGIN) {
                return Optional.empty();
            }
            pool.opened++;
        }
        return Optional.of(new Lease(ConnectionReuse.CONNECTION_ID + "-" + origin + "-" + opened.incrementAndGet(),
                takenIn, null, false));
    }

    void putBack(SendPath path, HttpService service, Lease lease) {
        OriginPool pool = poolOf(OriginConnections.originOf(service));
        synchronized (pool) {
            if (lease.generation() == generation.get()) {
                pool.idleOn(path).addFirst(new IdleConnection(lease.connectionId(), clock.instant()));
            }
        }
    }

    void closedByServer(HttpService service, Lease lease) {
        OriginPool pool = poolOf(OriginConnections.originOf(service));
        synchronized (pool) {
            if (lease.generation() == generation.get()) {
                pool.opened--;
            }
        }
    }

    boolean idledPastTheLimit(Lease lease) {
        return lease.answeredAt() != null
                && Duration.between(lease.answeredAt(), clock.instant()).compareTo(IDLE_LIMIT) > 0;
    }

    void forget() {
        generation.incrementAndGet();
        poolByOrigin.clear();
    }

    private OriginPool poolOf(String origin) {
        return poolByOrigin.computeIfAbsent(origin, key -> new OriginPool());
    }

    record Lease(String connectionId, long generation, Instant answeredAt, boolean revived) {
    }

    private static final class OriginPool {
        private final Map<SendPath, Deque<IdleConnection>> idleByPath = new EnumMap<>(SendPath.class);
        private int opened;

        Deque<IdleConnection> idleOn(SendPath path) {
            return idleByPath.computeIfAbsent(path, unused -> new ArrayDeque<>());
        }
    }

    private record IdleConnection(String connectionId, Instant answeredAt) {

        boolean freshAt(Instant now) {
            return Duration.between(answeredAt, now).compareTo(IDLE_LIMIT) <= 0;
        }
    }
}
