package com.mcpscanner.ui.access;

import java.util.List;

public interface SignInFailures {

    SignInFailures NONE = new SignInFailures() {
        @Override
        public List<SignInFailure> current() {
            return List.of();
        }

        @Override
        public void addListener(Runnable listener) {
        }

        @Override
        public void removeListener(Runnable listener) {
        }
    };

    List<SignInFailure> current();

    void addListener(Runnable listener);

    void removeListener(Runnable listener);
}
