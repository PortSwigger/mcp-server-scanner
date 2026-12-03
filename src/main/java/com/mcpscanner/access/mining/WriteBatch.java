package com.mcpscanner.access.mining;

import java.util.List;
import java.util.function.BiPredicate;

public record WriteBatch(List<UserWrites> users) {

    public WriteBatch {
        users = users.stream().filter(user -> !user.calls().isEmpty()).toList();
    }

    public static WriteBatch of(String user, List<MiningCall.ToolCall> calls) {
        return new WriteBatch(List.of(new UserWrites(user, calls)));
    }

    public List<MiningCall.ToolCall> calls() {
        return users.stream().flatMap(user -> user.calls().stream()).toList();
    }

    public boolean isEmpty() {
        return users.isEmpty();
    }

    WriteBatch only(BiPredicate<String, MiningCall.ToolCall> keep) {
        return new WriteBatch(users.stream().map(user -> new UserWrites(user.user(),
                user.calls().stream().filter(call -> keep.test(user.user(), call)).toList())).toList());
    }

    public record UserWrites(String user, List<MiningCall.ToolCall> calls) {

        public UserWrites {
            calls = List.copyOf(calls);
        }
    }
}
