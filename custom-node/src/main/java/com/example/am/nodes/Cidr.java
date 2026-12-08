package com.example.am.nodes;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Collection;

/** Small, dependency-free IPv4/IPv6 CIDR matcher. */
final class Cidr {
    private Cidr() { }

    static boolean anyContains(Collection<String> cidrs, String ip) {
        if (ip == null || ip.isBlank()) {
            return false;
        }
        for (String cidr : cidrs) {
            if (contains(cidr.trim(), ip.trim())) {
                return true;
            }
        }
        return false;
    }

    static boolean contains(String cidr, String ip) {
        try {
            String[] parts = cidr.split("/");
            byte[] net = literal(parts[0]);
            byte[] addr = literal(ip);
            if (net.length != addr.length) {
                return false; // IPv4 vs IPv6
            }
            int prefix = parts.length > 1 ? Integer.parseInt(parts[1]) : net.length * 8;
            for (int i = 0; i < net.length && prefix > 0; i++, prefix -= 8) {
                int mask = prefix >= 8 ? 0xFF : (0xFF << (8 - prefix)) & 0xFF;
                if ((net[i] & mask) != (addr[i] & mask)) {
                    return false;
                }
            }
            return true;
        } catch (UnknownHostException | NumberFormatException e) {
            return false;
        }
    }

    /** Parses an IP literal only; refuses hostnames so no DNS lookup can happen. */
    private static byte[] literal(String s) throws UnknownHostException {
        if (!s.matches("[0-9a-fA-F:.]+")) {
            throw new UnknownHostException("not an IP literal: " + s);
        }
        return InetAddress.getByName(s).getAddress();
    }
}
