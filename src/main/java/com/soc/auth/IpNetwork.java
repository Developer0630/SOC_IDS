package com.soc.auth;

public record IpNetwork(String canonicalCidr, byte[] networkAddress, int prefixLength) {
    public IpNetwork {
        networkAddress = networkAddress.clone();
    }

    @Override
    public byte[] networkAddress() {
        return networkAddress.clone();
    }

    public static IpNetwork parse(String input) {
        if (input == null || input.isBlank()) {
            throw new IllegalArgumentException("Enter an IP address or CIDR network.");
        }
        String value = input.trim();
        if (value.contains("%")) {
            throw new IllegalArgumentException("Scoped IPv6 addresses are not supported.");
        }
        String[] parts = value.split("/", -1);
        if (parts.length > 2 || parts[0].isBlank()) {
            throw new IllegalArgumentException("Enter one IP address with an optional CIDR prefix.");
        }
        byte[] address = parseAddress(parts[0]);
        int maxPrefix = address.length * 8;
        int prefix = parts.length == 1 ? maxPrefix : parsePrefix(parts[1], maxPrefix);
        byte[] network = address.clone();
        for (int bit = prefix; bit < maxPrefix; bit++) {
            int byteIndex = bit / 8;
            network[byteIndex] &= (byte) ~(1 << (7 - bit % 8));
        }
        String canonicalAddress = network.length == 4 ? formatIpv4(network) : formatIpv6(network);
        return new IpNetwork(canonicalAddress + "/" + prefix, network, prefix);
    }

    private static byte[] parseAddress(String value) {
        if (value.indexOf(':') >= 0) {
            return parseIpv6(value);
        }
        return parseIpv4(value);
    }

    private static byte[] parseIpv4(String value) {
        String[] octets = value.split("\\.", -1);
        if (octets.length != 4) {
            throw new IllegalArgumentException("Enter a valid numeric IPv4 address.");
        }
        byte[] bytes = new byte[4];
        for (int index = 0; index < octets.length; index++) {
            if (!octets[index].matches("[0-9]{1,3}")) {
                throw new IllegalArgumentException("Enter a valid numeric IPv4 address.");
            }
            int valueOctet = Integer.parseInt(octets[index]);
            if (valueOctet > 255) {
                throw new IllegalArgumentException("IPv4 octets must be between 0 and 255.");
            }
            bytes[index] = (byte) valueOctet;
        }
        return bytes;
    }

    private static byte[] parseIpv6(String value) {
        String address = value;
        if (address.indexOf('.') >= 0) {
            int lastColon = address.lastIndexOf(':');
            if (lastColon < 0 || lastColon == address.length() - 1) {
                throw new IllegalArgumentException("Enter a valid IPv6 address.");
            }
            byte[] ipv4Suffix = parseIpv4(address.substring(lastColon + 1));
            int firstWord = (Byte.toUnsignedInt(ipv4Suffix[0]) << 8)
                    | Byte.toUnsignedInt(ipv4Suffix[1]);
            int secondWord = (Byte.toUnsignedInt(ipv4Suffix[2]) << 8)
                    | Byte.toUnsignedInt(ipv4Suffix[3]);
            address = address.substring(0, lastColon + 1)
                    + Integer.toHexString(firstWord) + ":" + Integer.toHexString(secondWord);
        }

        int compression = address.indexOf("::");
        if (compression >= 0 && address.indexOf("::", compression + 2) >= 0) {
            throw new IllegalArgumentException("Enter a valid IPv6 address.");
        }

        int[] words = new int[8];
        if (compression < 0) {
            int[] parsedWords = parseIpv6Words(address);
            if (parsedWords.length != words.length) {
                throw new IllegalArgumentException("Enter a valid IPv6 address.");
            }
            System.arraycopy(parsedWords, 0, words, 0, words.length);
        } else {
            int[] left = parseIpv6Words(address.substring(0, compression));
            int[] right = parseIpv6Words(address.substring(compression + 2));
            int zeroWords = words.length - left.length - right.length;
            if (zeroWords < 1) {
                throw new IllegalArgumentException("Enter a valid IPv6 address.");
            }
            System.arraycopy(left, 0, words, 0, left.length);
            System.arraycopy(right, 0, words, left.length + zeroWords, right.length);
        }

        byte[] bytes = new byte[16];
        for (int index = 0; index < words.length; index++) {
            bytes[index * 2] = (byte) (words[index] >>> 8);
            bytes[index * 2 + 1] = (byte) words[index];
        }
        return bytes;
    }

    private static int[] parseIpv6Words(String value) {
        if (value.isEmpty()) {
            return new int[0];
        }
        String[] parts = value.split(":", -1);
        int[] words = new int[parts.length];
        for (int index = 0; index < parts.length; index++) {
            if (!parts[index].matches("[0-9a-fA-F]{1,4}")) {
                throw new IllegalArgumentException("Enter a valid IPv6 address.");
            }
            words[index] = Integer.parseInt(parts[index], 16);
        }
        return words;
    }

    private static String formatIpv4(byte[] address) {
        return Byte.toUnsignedInt(address[0]) + "."
                + Byte.toUnsignedInt(address[1]) + "."
                + Byte.toUnsignedInt(address[2]) + "."
                + Byte.toUnsignedInt(address[3]);
    }

    private static String formatIpv6(byte[] address) {
        int[] words = new int[8];
        for (int index = 0; index < words.length; index++) {
            words[index] = (Byte.toUnsignedInt(address[index * 2]) << 8)
                    | Byte.toUnsignedInt(address[index * 2 + 1]);
        }

        int bestStart = -1;
        int bestLength = 1;
        for (int index = 0; index < words.length;) {
            if (words[index] != 0) {
                index++;
                continue;
            }
            int runStart = index;
            while (index < words.length && words[index] == 0) {
                index++;
            }
            int runLength = index - runStart;
            if (runLength > bestLength) {
                bestStart = runStart;
                bestLength = runLength;
            }
        }

        StringBuilder result = new StringBuilder();
        for (int index = 0; index < words.length;) {
            if (index == bestStart) {
                result.append("::");
                index += bestLength;
                continue;
            }
            if (!result.isEmpty() && result.charAt(result.length() - 1) != ':') {
                result.append(':');
            }
            result.append(Integer.toHexString(words[index]));
            index++;
        }
        return result.toString();
    }

    private static int parsePrefix(String value, int maxPrefix) {
        if (!value.matches("[0-9]{1,3}")) {
            throw new IllegalArgumentException("CIDR prefix must be a decimal number.");
        }
        int prefix = Integer.parseInt(value);
        if (prefix < 0 || prefix > maxPrefix) {
            throw new IllegalArgumentException("CIDR prefix must be between 0 and " + maxPrefix + ".");
        }
        return prefix;
    }
}
