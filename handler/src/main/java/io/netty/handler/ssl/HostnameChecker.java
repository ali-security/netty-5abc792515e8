/*
 * Copyright 2026 The Netty Project
 *
 * The Netty Project licenses this file to you under the Apache License,
 * version 2.0 (the "License"); you may not use this file except in compliance
 * with the License. You may obtain a copy of the License at:
 *
 *   https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS, WITHOUT
 * WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied. See the
 * License for the specific language governing permissions and limitations
 * under the License.
 */
package io.netty.handler.ssl;

import io.netty.util.NetUtil;

import java.net.IDN;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Arrays;
import java.util.Collection;
import java.util.List;
import java.util.Locale;
import javax.naming.directory.Attribute;
import javax.naming.ldap.LdapName;
import javax.naming.ldap.Rdn;

import static io.netty.handler.ssl.EnhancingX509ExtendedTrustManager.ALTNAME_DNS;
import static io.netty.handler.ssl.EnhancingX509ExtendedTrustManager.ALTNAME_IP;

/**
 * Checks that a server certificate was issued for the host name or IP address the client connected to.
 * <p>
 * This is used for endpoint identification when the configured {@link javax.net.ssl.X509TrustManager} is not an
 * {@link javax.net.ssl.X509ExtendedTrustManager}, and so has no access to the {@link javax.net.ssl.SSLEngine} to do
 * it itself. The rules follow <a href="https://www.rfc-editor.org/rfc/rfc2818#section-3.1">RFC 2818</a> and
 * <a href="https://www.rfc-editor.org/rfc/rfc6125#section-6.4">RFC 6125</a>, like the JDK does for {@code HTTPS}:
 * <ul>
 *     <li>An IP address must match one of the {@code iPAddress} subject alternative names.</li>
 *     <li>A host name must match one of the {@code dNSName} subject alternative names. Only if the certificate has
 *     no {@code dNSName} subject alternative name, the most specific common name of the subject is used.</li>
 *     <li>Host names are compared case-insensitive and a trailing dot is ignored. A wildcard is only supported as the
 *     complete left-most label (for example {@code *.netty.io}) and matches exactly one label.</li>
 * </ul>
 */
final class HostnameChecker {

    private HostnameChecker() { }

    /**
     * Checks that the given certificate matches the given host name or IP address.
     *
     * @param hostname the host name or IP address the client connected to.
     * @param cert the certificate of the server.
     * @throws CertificateException if the certificate does not match.
     */
    static void checkIdentity(String hostname, X509Certificate cert) throws CertificateException {
        String host = hostname;
        // If IPv6 strip off the "[]"
        if (host.length() > 2 && host.charAt(0) == '[' && host.charAt(host.length() - 1) == ']') {
            host = host.substring(1, host.length() - 1);
        }
        if (NetUtil.isValidIpV4Address(host) || NetUtil.isValidIpV6Address(host)) {
            matchIp(host, cert);
        } else {
            matchDns(host, cert);
        }
    }

    private static void matchIp(String expectedIp, X509Certificate cert) throws CertificateException {
        byte[] expected = NetUtil.createByteArrayFromIpAddressString(expectedIp);
        Collection<List<?>> subjectAltNames = cert.getSubjectAlternativeNames();
        if (expected != null && subjectAltNames != null) {
            for (List<?> altName : subjectAltNames) {
                if (altNameType(altName) == ALTNAME_IP) {
                    Object value = altName.get(1);
                    // Compare the bytes so a long IPv6 address also matches its abbreviated form.
                    if (value instanceof String &&
                            Arrays.equals(expected, NetUtil.createByteArrayFromIpAddressString((String) value))) {
                        return;
                    }
                }
            }
        }
        throw new CertificateException(
                "No subject alternative names matching IP address " + expectedIp + " found");
    }

    private static void matchDns(String expectedName, X509Certificate cert) throws CertificateException {
        String hostname = normalize(expectedName);
        Collection<List<?>> subjectAltNames = cert.getSubjectAlternativeNames();
        if (subjectAltNames != null) {
            boolean foundDns = false;
            for (List<?> altName : subjectAltNames) {
                if (altNameType(altName) == ALTNAME_DNS) {
                    foundDns = true;
                    Object value = altName.get(1);
                    if (value instanceof String && matchName(hostname, (String) value)) {
                        return;
                    }
                }
            }
            if (foundDns) {
                // If the certificate contains any subject alternative names of type DNS but none match, reject.
                throw new CertificateException(
                        "No subject alternative DNS name matching " + expectedName + " found");
            }
        }
        String commonName = commonName(cert);
        if (commonName != null && matchName(hostname, commonName)) {
            return;
        }
        throw new CertificateException("No name matching " + expectedName + " found");
    }

    private static int altNameType(List<?> altName) {
        if (altName == null || altName.size() < 2) {
            // We expect at least a pair of 'nameType:value' in that list.
            return -1;
        }
        Object type = altName.get(0);
        return type instanceof Integer ? (Integer) type : -1;
    }

    private static boolean matchName(String hostname, String pattern) {
        String template = normalize(pattern);
        if (!isValidName(hostname) || !isValidName(template)) {
            return false;
        }
        if (template.indexOf('*') == -1) {
            return hostname.equals(template);
        }
        // Only a wildcard that is the complete left-most label is supported, like "*.netty.io".
        if (!template.startsWith("*.") || template.indexOf('*', 1) != -1 || hostname.indexOf('*') != -1) {
            return false;
        }
        // The suffix includes the leading dot, like ".netty.io".
        String suffix = template.substring(1);
        if (!hostname.endsWith(suffix)) {
            return false;
        }
        // The wildcard must match exactly one non-empty label.
        int labelLength = hostname.length() - suffix.length();
        return labelLength > 0 && hostname.lastIndexOf('.', labelLength - 1) == -1;
    }

    private static boolean isValidName(String name) {
        return name != null && !name.isEmpty() && name.charAt(0) != '.' && !name.contains("..");
    }

    private static String normalize(String name) {
        String normalized = name;
        if (!isAscii(normalized)) {
            // Certificates contain internationalized domain names in their ASCII form.
            try {
                normalized = IDN.toASCII(normalized);
            } catch (IllegalArgumentException e) {
                return null;
            }
        }
        normalized = normalized.toLowerCase(Locale.ROOT);
        // A trailing dot denotes the absolute form of the same name.
        if (normalized.endsWith(".")) {
            normalized = normalized.substring(0, normalized.length() - 1);
        }
        return normalized;
    }

    private static boolean isAscii(String name) {
        for (int i = 0; i < name.length(); i++) {
            if (name.charAt(i) > 0x7F) {
                return false;
            }
        }
        return true;
    }

    private static String commonName(X509Certificate cert) {
        try {
            List<Rdn> rdns = new LdapName(cert.getSubjectX500Principal().getName()).getRdns();
            // The RDNs are returned in reverse order, so iterate backwards to find the most specific common name.
            for (int i = rdns.size() - 1; i >= 0; i--) {
                Attribute cn = rdns.get(i).toAttributes().get("CN");
                if (cn != null) {
                    Object value = cn.get();
                    return value instanceof String ? (String) value : null;
                }
            }
        } catch (Exception ignore) {
            // Not able to parse the subject, so there is no common name to match.
        }
        return null;
    }
}
