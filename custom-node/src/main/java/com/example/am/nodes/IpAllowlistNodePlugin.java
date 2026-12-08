package com.example.am.nodes;

import java.util.List;
import java.util.Map;

import org.forgerock.openam.auth.node.api.AbstractNodeAmPlugin;
import org.forgerock.openam.auth.node.api.Node;

/**
 * Registers the node with AM. AM discovers this class through
 * META-INF/services/org.forgerock.openam.plugins.AmPlugin (Java ServiceLoader).
 * Bump the version when the node's config schema changes and implement upgrade().
 */
public class IpAllowlistNodePlugin extends AbstractNodeAmPlugin {

    static final String VERSION = "1.0.0";

    @Override
    protected Map<String, Iterable<? extends Class<? extends Node>>> getNodesByVersion() {
        return Map.of(VERSION, List.of(IpAllowlistNode.class));
    }

    @Override
    public String getPluginVersion() {
        return VERSION;
    }
}
