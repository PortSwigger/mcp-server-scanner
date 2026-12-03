package com.mcpscanner.mcp;

import java.util.List;
import java.util.Set;
import java.util.stream.IntStream;

final class WriteLikeName {

    private static final Set<String> WRITE_VERBS = Set.of(
            "delete", "del", "remove", "rm", "update", "upsert", "create", "insert", "add", "send", "post", "put",
            "patch", "set", "write", "edit", "modify", "change", "save", "store", "pay", "charge", "refund",
            "transfer", "drop", "destroy", "purge", "erase", "clear", "reset", "revoke", "grant", "approve",
            "reject", "execute", "exec", "run", "invoke", "trigger", "publish", "upload", "import", "move", "rename",
            "cancel", "submit", "archive", "unarchive", "restore", "invite", "assign", "unassign", "enable",
            "disable", "start", "stop", "kill", "terminate", "apply", "merge", "push", "commit", "deploy", "mutate",
            "register", "subscribe", "unsubscribe", "unlock", "toggle", "unshare", "follow", "unfollow", "buy",
            "sell", "notify", "attach", "detach", "sync", "generate", "provision", "rotate", "login", "logout",
            "reload", "refresh", "rebuild", "reindex", "seed", "append", "prepend", "copy", "duplicate", "clone",
            "enqueue", "schedule", "capture", "end", "record", "increment", "decrement", "mark", "flag", "replace",
            "lock", "ban", "block", "close", "accept", "confirm", "share", "transition", "process", "checkout",
            "deactivate", "activate",
            "wipe", "truncate", "flush", "shred", "nuke", "evict", "invalidate", "expire", "forget", "unregister",
            "ack", "acknowledge", "nack", "consume", "pop", "dequeue", "reserve", "redeem", "withdraw",
            "regenerate", "reissue", "renew", "mint", "new", "next", "otp", "dispatch", "signin", "signup");

    private static final Set<String> WRITE_VERBS_WHEN_LEADING = Set.of(
            "email", "mail", "sms", "issue", "claim", "lease", "deposit", "broadcast");

    private static final Set<String> CONJUNCTIONS = Set.of("and", "then", "or", "plus");

    private static final Set<String> DESTRUCTIVE_VERBS = Set.of(
            "delete", "del", "remove", "rm", "drop", "destroy", "purge", "erase", "clear", "reset", "revoke", "kill",
            "terminate", "cancel", "unshare", "unsubscribe", "deactivate", "disable", "ban", "block", "logout",
            "wipe", "truncate", "flush", "shred", "nuke", "evict", "invalidate", "expire", "forget", "unregister");

    private WriteLikeName() {
    }

    static boolean destructive(String name) {
        return NameTokens.of(name).stream().anyMatch(DESTRUCTIVE_VERBS::contains);
    }

    static boolean matches(String name) {
        List<String> tokens = NameTokens.of(name);
        return IntStream.range(0, tokens.size()).anyMatch(index -> WRITE_VERBS.contains(tokens.get(index))
                || WRITE_VERBS_WHEN_LEADING.contains(tokens.get(index)) && leading(tokens, index));
    }

    private static boolean leading(List<String> tokens, int index) {
        return index == 0 || CONJUNCTIONS.contains(tokens.get(index - 1));
    }
}
