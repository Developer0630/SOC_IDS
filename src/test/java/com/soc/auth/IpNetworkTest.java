package com.soc.auth;

import org.junit.jupiter.api.Test;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

class IpNetworkTest {
    @Test
    void normalizesIpv4HostAndNetworkAddresses() {
        IpNetwork host = IpNetwork.parse("192.0.2.17");
        IpNetwork network = IpNetwork.parse("192.0.2.17/24");

        assertEquals("192.0.2.17/32", host.canonicalCidr());
        assertEquals("192.0.2.0/24", network.canonicalCidr());
        assertArrayEquals(new byte[]{(byte) 192, 0, 2, 0}, network.networkAddress());
    }

    @Test
    void normalizesIpv6NetworkAndFullPrefix() {
        IpNetwork network = IpNetwork.parse("2001:db8::1/64");
        IpNetwork host = IpNetwork.parse("2001:db8::1");

        assertEquals("2001:db8::/64", network.canonicalCidr());
        assertEquals(16, network.networkAddress().length);
        assertEquals(128, host.prefixLength());
    }

    @Test
    void canonicalizesEquivalentIpv6NetworkSpellings() {
        IpNetwork compressed = IpNetwork.parse("2001:db8:1662:ebfc::/64");
        IpNetwork expanded = IpNetwork.parse("2001:db8:1662:ebfc:0:0:0:0/64");

        assertEquals("2001:db8:1662:ebfc::/64", compressed.canonicalCidr());
        assertEquals(compressed.canonicalCidr(), expanded.canonicalCidr());
        assertArrayEquals(compressed.networkAddress(), expanded.networkAddress());
        assertEquals(64, compressed.prefixLength());
        assertEquals(64, expanded.prefixLength());
    }

    @Test
    void rejectsHostnamesMalformedAddressesAndInvalidPrefixes() {
        assertThrows(IllegalArgumentException.class, () -> IpNetwork.parse("example.com"));
        assertThrows(IllegalArgumentException.class, () -> IpNetwork.parse("192.0.2.256"));
        assertThrows(IllegalArgumentException.class, () -> IpNetwork.parse("192.0.2.1/33"));
        assertThrows(IllegalArgumentException.class, () -> IpNetwork.parse("2001:db8::1%eth0"));
        assertThrows(IllegalArgumentException.class, () -> IpNetwork.parse("192.0.2.1/"));
    }
}
