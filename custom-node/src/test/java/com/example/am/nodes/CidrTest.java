package com.example.am.nodes;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;

import org.junit.jupiter.api.Test;

class CidrTest {
    @Test
    void matchesIpv4Ranges() {
        assertTrue(Cidr.contains("10.10.0.0/16", "10.10.42.7"));
        assertFalse(Cidr.contains("10.10.0.0/16", "10.11.0.1"));
        assertTrue(Cidr.contains("172.16.0.0/12", "172.31.255.255"));
        assertFalse(Cidr.contains("172.16.0.0/12", "172.32.0.0"));
        assertTrue(Cidr.contains("192.0.2.1/32", "192.0.2.1"));
        assertTrue(Cidr.contains("0.0.0.0/0", "8.8.8.8"));
    }

    @Test
    void matchesIpv6AndRejectsMixedFamilies() {
        assertTrue(Cidr.contains("2001:db8::/32", "2001:db8:1::5"));
        assertFalse(Cidr.contains("2001:db8::/32", "2001:db9::1"));
        assertFalse(Cidr.contains("10.0.0.0/8", "::1"));
    }

    @Test
    void rejectsGarbageWithoutDnsLookups() {
        assertFalse(Cidr.anyContains(List.of("10.0.0.0/8"), "evil.example.com"));
        assertFalse(Cidr.anyContains(List.of("10.0.0.0/8"), ""));
        assertFalse(Cidr.anyContains(List.of("10.0.0.0/8"), null));
        assertFalse(Cidr.anyContains(List.of("not-a-cidr"), "10.0.0.1"));
    }
}
