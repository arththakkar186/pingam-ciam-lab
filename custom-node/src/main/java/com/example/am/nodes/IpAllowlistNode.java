package com.example.am.nodes;

import java.util.Set;

import org.forgerock.openam.annotations.sm.Attribute;
import org.forgerock.openam.auth.node.api.AbstractDecisionNode;
import org.forgerock.openam.auth.node.api.Action;
import org.forgerock.openam.auth.node.api.Node;
import org.forgerock.openam.auth.node.api.TreeContext;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import com.google.inject.assistedinject.Assisted;

import jakarta.inject.Inject;

/**
 * Decision node: is the client IP inside one of the configured CIDR ranges?
 * Outcomes: {@code true} (allowed) / {@code false} (not allowed).
 * Writes {@code ipAllowlisted} to shared state so later nodes or scripts can use it.
 */
@Node.Metadata(outcomeProvider = AbstractDecisionNode.OutcomeProvider.class,
        configClass = IpAllowlistNode.Config.class,
        tags = {"contextual", "risk"})
public class IpAllowlistNode extends AbstractDecisionNode {

    private static final Logger LOG = LoggerFactory.getLogger(IpAllowlistNode.class);

    /** Node configuration, rendered automatically in the AM tree designer. */
    public interface Config {
        @Attribute(order = 100)
        default Set<String> allowedCidrs() {
            return Set.of("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.1/32");
        }

        @Attribute(order = 200)
        default boolean trustXForwardedFor() {
            return false;
        }
    }

    private final Config config;

    @Inject
    public IpAllowlistNode(@Assisted Config config) {
        this.config = config;
    }

    @Override
    public Action process(TreeContext context) {
        String clientIp = resolveClientIp(context);
        boolean allowed = Cidr.anyContains(config.allowedCidrs(), clientIp);
        LOG.debug("IpAllowlistNode: clientIp={} allowed={}", clientIp, allowed);
        context.getStateFor(this).putShared("ipAllowlisted", allowed);
        return goTo(allowed).build();
    }

    private String resolveClientIp(TreeContext context) {
        if (config.trustXForwardedFor()) {
            var xff = context.request.headers.get("X-Forwarded-For");
            if (xff != null && !xff.isEmpty()) {
                return xff.get(0).split(",")[0].trim();
            }
        }
        return context.request.clientIp;
    }
}
