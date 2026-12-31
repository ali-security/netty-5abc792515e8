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

import io.netty.pkitesting.CertificateBuilder;
import io.netty.pkitesting.X509Bundle;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.GeneralName;
import org.bouncycastle.asn1.x509.GeneralNames;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class HostnameCheckerTest {

    private static X509Bundle issuer;

    @BeforeAll
    public static void createIssuer() throws Exception {
        issuer = new CertificateBuilder()
                .subject("CN=Netty Test CA")
                .setIsCertificateAuthority(true)
                .buildSelfSigned();
    }

    @Test
    public void testExactDnsMatch() throws Exception {
        X509Certificate cert = new CertificateBuilder()
                .subject("CN=other.netty.io")
                .addSanDnsName("netty.io")
                .addSanDnsName("www.netty.io")
                .buildIssuedBy(issuer).getCertificate();

        assertMatches("netty.io", cert);
        assertMatches("www.netty.io", cert);
        // Case-insensitive and a trailing dot is ignored.
        assertMatches("NeTTy.IO", cert);
        assertMatches("netty.io.", cert);
    }

    @Test
    public void testDnsMismatch() throws Exception {
        X509Certificate cert = new CertificateBuilder()
                .subject("CN=netty.io")
                .addSanDnsName("evil.netty.io")
                .buildIssuedBy(issuer).getCertificate();

        assertNotMatches("io", cert);
        assertNotMatches("sub.evil.netty.io", cert);
        assertNotMatches("evil.netty.io.com", cert);
        // The common name must not be used as there is a DNS subject alternative name.
        assertNotMatches("netty.io", cert);
    }

    @Test
    public void testWildcardMatch() throws Exception {
        X509Certificate cert = certWithDnsSans("CN=netty.io", "*.netty.io");

        assertMatches("www.netty.io", cert);
        assertMatches("WWW.Netty.IO.", cert);
        // A wildcard matches exactly one label.
        assertNotMatches("netty.io", cert);
        assertNotMatches("a.b.netty.io", cert);
        assertNotMatches("www.netty.io.evil.com", cert);
    }

    @Test
    public void testWildcardOnlyAsCompleteLeftMostLabel() throws Exception {
        assertNotMatches("www.netty.io", certWithDnsSans("CN=other.netty.io", "w*.netty.io"));
        assertNotMatches("www.netty.io", certWithDnsSans("CN=other.netty.io", "www.*.io"));
        assertNotMatches("www.netty.io", certWithDnsSans("CN=other.netty.io", "*.*.io"));
        assertNotMatches("www.netty.io", certWithDnsSans("CN=other.netty.io", "*"));
        assertNotMatches("io", certWithDnsSans("CN=other.netty.io", "*."));
    }

    @Test
    public void testIpAddressMatch() throws Exception {
        X509Certificate cert = new CertificateBuilder()
                .subject("CN=127.0.0.1")
                .addSanDnsName("netty.io")
                .addSanIpAddress("127.0.0.1")
                .addSanIpAddress("2001:db8:0:0:0:0:0:1")
                .buildIssuedBy(issuer).getCertificate();

        assertMatches("127.0.0.1", cert);
        assertMatches("2001:db8::1", cert);
        assertMatches("[2001:db8::1]", cert);
        assertMatches("2001:DB8:0:0:0:0:0:1", cert);

        assertNotMatches("127.0.0.2", cert);
        assertNotMatches("2001:db8::2", cert);
    }

    @Test
    public void testIpAddressDoesNotMatchDnsOrCommonName() throws Exception {
        X509Certificate cert = new CertificateBuilder()
                .subject("CN=127.0.0.1")
                .addSanDnsName("127.0.0.1")
                .buildIssuedBy(issuer).getCertificate();
        assertNotMatches("127.0.0.1", cert);

        X509Certificate cnOnly = new CertificateBuilder()
                .subject("CN=127.0.0.1")
                .buildIssuedBy(issuer).getCertificate();
        assertNotMatches("127.0.0.1", cnOnly);
    }

    @Test
    public void testDnsDoesNotMatchIpAddress() throws Exception {
        X509Certificate cert = new CertificateBuilder()
                .subject("CN=other.netty.io")
                .addSanIpAddress("127.0.0.1")
                .buildIssuedBy(issuer).getCertificate();
        assertNotMatches("netty.io", cert);
    }

    @Test
    public void testCommonNameFallback() throws Exception {
        X509Certificate cert = new CertificateBuilder()
                .subject("CN=netty.io, O=Netty")
                .buildIssuedBy(issuer).getCertificate();

        assertMatches("netty.io", cert);
        assertMatches("NETTY.io.", cert);
        assertNotMatches("www.netty.io", cert);
        assertNotMatches("evil.io", cert);
    }

    @Test
    public void testCommonNameFallbackWithIpAddressSanOnly() throws Exception {
        // There is no DNS subject alternative name, so the common name is used.
        X509Certificate cert = new CertificateBuilder()
                .subject("CN=netty.io")
                .addSanIpAddress("127.0.0.1")
                .buildIssuedBy(issuer).getCertificate();

        assertMatches("netty.io", cert);
        assertNotMatches("evil.io", cert);
    }

    @Test
    public void testMostSpecificCommonNameIsUsed() throws Exception {
        X509Certificate cert = new CertificateBuilder()
                .subject("CN=netty.io, OU=Netty, CN=evil.io")
                .buildIssuedBy(issuer).getCertificate();

        assertMatches("netty.io", cert);
        assertNotMatches("evil.io", cert);
    }

    @Test
    public void testNoCommonName() throws Exception {
        X509Certificate cert = new CertificateBuilder()
                .subject("O=netty.io")
                .buildIssuedBy(issuer).getCertificate();
        assertNotMatches("netty.io", cert);
    }

    @Test
    public void testInternationalizedDomainName() throws Exception {
        X509Certificate cert = new CertificateBuilder()
                .subject("CN=other.netty.io")
                .addSanDnsName("xn--bcher-kva.example")
                .buildIssuedBy(issuer).getCertificate();

        assertMatches("xn--bcher-kva.example", cert);
        assertMatches("bücher.example", cert);
        assertNotMatches("bucher.example", cert);
    }

    private static X509Certificate certWithDnsSans(String subject, String... dnsNames) throws Exception {
        GeneralName[] names = new GeneralName[dnsNames.length];
        for (int i = 0; i < dnsNames.length; i++) {
            names[i] = new GeneralName(GeneralName.dNSName, dnsNames[i]);
        }
        // Encode the subject alternative names directly, as CertificateBuilder only accepts valid host names.
        return new CertificateBuilder()
                .subject(subject)
                .addExtensionOctetString(Extension.subjectAlternativeName.getId(), false,
                        new GeneralNames(names).getEncoded("DER"))
                .buildIssuedBy(issuer).getCertificate();
    }

    private static void assertMatches(final String hostname, final X509Certificate cert) {
        assertDoesNotThrow(() -> HostnameChecker.checkIdentity(hostname, cert),
                "Expected " + hostname + " to match");
    }

    private static void assertNotMatches(final String hostname, final X509Certificate cert) {
        assertThrows(CertificateException.class, () -> HostnameChecker.checkIdentity(hostname, cert),
                "Expected " + hostname + " to not match");
    }
}
