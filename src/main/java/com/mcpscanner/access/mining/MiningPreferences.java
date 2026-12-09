package com.mcpscanner.access.mining;

import com.mcpscanner.config.ExtensionConfigStore;
import com.mcpscanner.config.ResourceCap;

import java.util.Optional;

public final class MiningPreferences {

    private final ExtensionConfigStore config;

    public MiningPreferences(ExtensionConfigStore config) {
        this.config = config;
    }

    public int passes() {
        return Optional.ofNullable(config.miningPasses()).flatMap(MiningPreferences::parsedPasses)
                .orElse(MiningSettings.DEFAULT_PASSES);
    }

    public void setPasses(int passes) {
        config.setMiningPasses(Integer.toString(MiningSettings.defaults().withPasses(passes).passes()));
    }

    public boolean minedIdsInWriteTools() {
        return config.minedIdsInWriteTools();
    }

    public void setMinedIdsInWriteTools(boolean use) {
        config.setMinedIdsInWriteTools(use);
    }

    public MiningSettings settings() {
        return MiningSettings.defaults().withPasses(passes())
                .withRequestCeiling(Math.toIntExact(config.resourceCap(ResourceCap.MINING_REQUESTS_PER_USER)));
    }

    private static Optional<Integer> parsedPasses(String stored) {
        try {
            int passes = Integer.parseInt(stored.trim());
            return passes >= MiningSettings.MIN_PASSES && passes <= MiningSettings.MAX_PASSES
                    ? Optional.of(passes) : Optional.empty();
        } catch (NumberFormatException unreadable) {
            return Optional.empty();
        }
    }
}
