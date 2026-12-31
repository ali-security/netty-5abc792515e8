/*
 * Copyright 2016 The Netty Project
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

import io.netty.buffer.ByteBufAllocator;
import io.netty.handler.ssl.util.InsecureTrustManagerFactory;
import io.netty.pkitesting.CertificateBuilder;
import io.netty.pkitesting.X509Bundle;
import io.netty.util.ReferenceCountUtil;
import io.netty.util.internal.EmptyArrays;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLException;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.X509TrustManager;
import java.io.File;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class OpenSslClientContextTest extends SslContextTest  {

    @BeforeAll
    public static void checkOpenSsl() {
        OpenSsl.ensureAvailability();
    }

    @Override
    protected SslContext newSslContext(File crtFile, File keyFile, String pass) throws SSLException {
        return new OpenSslClientContext(crtFile, InsecureTrustManagerFactory.INSTANCE, crtFile, keyFile, pass,
                null, null, IdentityCipherSuiteFilter.INSTANCE, ApplicationProtocolConfig.DISABLED, 0, 0);
    }

    @Test
    public void testEndpointIdentificationWithNonExtendedTrustManager() throws Exception {
        // Building must work no matter if the X509TrustManager can be wrapped or not.
        SslContext context = SslContextBuilder.forClient()
                .sslProvider(SslProvider.OPENSSL)
                .trustManager(new NonExtendedTrustManager())
                .endpointIdentificationAlgorithm("HTTPS")
                .build();
        try {
            SSLEngine engine = context.newEngine(ByteBufAllocator.DEFAULT, "netty.io", 443);
            ReferenceCountUtil.release(engine);
        } finally {
            ReferenceCountUtil.release(context);
        }
    }

    @Test
    public void testNoEndpointIdentificationWithNonExtendedTrustManager() throws Exception {
        X509Certificate otherHost = newCertificate("evil.netty.io");
        SslContext context = SslContextBuilder.forClient()
                .sslProvider(SslProvider.OPENSSL)
                .trustManager(new NonExtendedTrustManager())
                .endpointIdentificationAlgorithm(null)
                .build();
        ReferenceCountedOpenSslEngine engine =
                (ReferenceCountedOpenSslEngine) context.newEngine(ByteBufAllocator.DEFAULT, "netty.io", 443);
        try {
            // Endpoint identification is disabled, so any certificate the trust manager accepts is fine.
            newVerifyCallback().verify(engine, new X509Certificate[] { otherHost }, "ECDHE_ECDSA");
        } finally {
            ReferenceCountUtil.release(engine);
            ReferenceCountUtil.release(context);
        }
    }

    @Test
    public void testNonExtendedTrustManagerVerifiesHostname() throws Exception {
        final X509Certificate otherHost = newCertificate("evil.netty.io");
        X509Certificate sameHost = newCertificate("netty.io");
        SslContext context = SslContextBuilder.forClient()
                .sslProvider(SslProvider.OPENSSL)
                .trustManager(new NonExtendedTrustManager())
                .endpointIdentificationAlgorithm("HTTPS")
                .build();
        final ReferenceCountedOpenSslEngine engine =
                (ReferenceCountedOpenSslEngine) context.newEngine(ByteBufAllocator.DEFAULT, "netty.io", 443);
        try {
            final ReferenceCountedOpenSslClientContext.TrustManagerVerifyCallback callback = newVerifyCallback();

            // The trust manager accepts every certificate, but the hostname does not match the certificate.
            assertThrows(CertificateException.class,
                    () -> callback.verify(engine, new X509Certificate[] { otherHost }, "ECDHE_ECDSA"));
            callback.verify(engine, new X509Certificate[] { sameHost }, "ECDHE_ECDSA");

            // Endpoint identification can be disabled per engine.
            SSLParameters parameters = engine.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm(null);
            engine.setSSLParameters(parameters);
            callback.verify(engine, new X509Certificate[] { otherHost }, "ECDHE_ECDSA");
        } finally {
            ReferenceCountUtil.release(engine);
            ReferenceCountUtil.release(context);
        }
    }

    @Test
    public void testNonExtendedTrustManagerVerifiesHostnameEnabledPerEngine() throws Exception {
        final X509Certificate otherHost = newCertificate("evil.netty.io");
        SslContext context = SslContextBuilder.forClient()
                .sslProvider(SslProvider.OPENSSL)
                .trustManager(new NonExtendedTrustManager())
                .endpointIdentificationAlgorithm(null)
                .build();
        final ReferenceCountedOpenSslEngine engine =
                (ReferenceCountedOpenSslEngine) context.newEngine(ByteBufAllocator.DEFAULT, "netty.io", 443);
        try {
            SSLParameters parameters = engine.getSSLParameters();
            parameters.setEndpointIdentificationAlgorithm("HTTPS");
            engine.setSSLParameters(parameters);

            final ReferenceCountedOpenSslClientContext.TrustManagerVerifyCallback callback = newVerifyCallback();
            assertThrows(CertificateException.class,
                    () -> callback.verify(engine, new X509Certificate[] { otherHost }, "ECDHE_ECDSA"));
        } finally {
            ReferenceCountUtil.release(engine);
            ReferenceCountUtil.release(context);
        }
    }

    @Test
    public void testNonExtendedTrustManagerFailureIsNotMasked() throws Exception {
        final X509Certificate sameHost = newCertificate("netty.io");
        SslContext context = SslContextBuilder.forClient()
                .sslProvider(SslProvider.OPENSSL)
                .trustManager(new NonExtendedTrustManager())
                .build();
        final ReferenceCountedOpenSslEngine engine =
                (ReferenceCountedOpenSslEngine) context.newEngine(ByteBufAllocator.DEFAULT, "netty.io", 443);
        try {
            final ReferenceCountedOpenSslClientContext.TrustManagerVerifyCallback callback =
                    new ReferenceCountedOpenSslClientContext.TrustManagerVerifyCallback(
                            Collections.<Long, ReferenceCountedOpenSslEngine>emptyMap(), new NonExtendedTrustManager() {
                        @Override
                        public void checkServerTrusted(X509Certificate[] chain, String authType)
                                throws CertificateException {
                            throw new CertificateException("untrusted");
                        }
                    });
            // The trust manager is always consulted, even if the hostname matches.
            assertThrows(CertificateException.class,
                    () -> callback.verify(engine, new X509Certificate[] { sameHost }, "ECDHE_ECDSA"));
        } finally {
            ReferenceCountUtil.release(engine);
            ReferenceCountUtil.release(context);
        }
    }

    private static ReferenceCountedOpenSslClientContext.TrustManagerVerifyCallback newVerifyCallback() {
        X509TrustManager manager = new NonExtendedTrustManager();
        assertFalse(ReferenceCountedOpenSslContext.useExtendedTrustManager(manager));
        return new ReferenceCountedOpenSslClientContext.TrustManagerVerifyCallback(
                Collections.<Long, ReferenceCountedOpenSslEngine>emptyMap(), manager);
    }

    private static X509Certificate newCertificate(String hostname) throws Exception {
        X509Bundle issuer = new CertificateBuilder()
                .subject("CN=Netty Test CA")
                .setIsCertificateAuthority(true)
                .buildSelfSigned();
        return new CertificateBuilder()
                .subject("CN=" + hostname)
                .addSanDnsName(hostname)
                .buildIssuedBy(issuer)
                .getCertificate();
    }

    /**
     * A {@link X509TrustManager} that is not a {@link javax.net.ssl.X509ExtendedTrustManager} and trusts every
     * certificate, so it can not do any endpoint identification itself.
     */
    private static class NonExtendedTrustManager implements X509TrustManager {
        @Override
        public void checkClientTrusted(X509Certificate[] chain, String authType) {
            // NOOP
        }

        @Override
        public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
            // NOOP
        }

        @Override
        public X509Certificate[] getAcceptedIssuers() {
            return EmptyArrays.EMPTY_X509_CERTIFICATES;
        }
    }
}
