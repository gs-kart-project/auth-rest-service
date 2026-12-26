package com.gskart.user.utils;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.io.ApplicationResourceLoader;
import org.springframework.core.io.Resource;
import org.springframework.stereotype.Component;

import java.io.IOException;
import java.io.InputStream;
import java.security.KeyStore;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.Certificate;
import java.security.cert.CertificateException;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;

@Component
public class GskartKeystore implements IGskartKeystore {
    @Value("${gskart.jwt.keystore.location}")
    private String keystoreLocation;

    @Value("${gskart.jwt.keystore.password}")
    private String keystorePassword;

    @Value("${gskart.jwt.keystore.keyPairAlias}")
    private String keyPairAlias;

    private KeyStore signingKeyStore;

    private KeyStore readKeystore() throws KeyStoreException, IOException, CertificateException, NoSuchAlgorithmException {
        if(signingKeyStore == null) {
            KeyStore keyStore = KeyStore.getInstance("PKCS12");
            Resource keystoreResource = ApplicationResourceLoader.get().getResource(keystoreLocation);
            try (InputStream keystoreStream = keystoreResource.getInputStream()) {
                keyStore.load(keystoreStream, keystorePassword.toCharArray());
            }
            signingKeyStore = keyStore;
        }
        return signingKeyStore;
    }

    public ECPublicKey readPublicKey() throws CertificateException, KeyStoreException, IOException, NoSuchAlgorithmException {
        KeyStore keyStore = readKeystore();
        Certificate certificate = keyStore.getCertificate(keyPairAlias);
        ECPublicKey publicKey = (ECPublicKey) certificate.getPublicKey();
        return publicKey;
    }

    public ECPrivateKey readPrivateKey() throws CertificateException, KeyStoreException, IOException, NoSuchAlgorithmException, UnrecoverableKeyException {
        KeyStore keyStore = readKeystore();
        ECPrivateKey privateKey = (ECPrivateKey) keyStore.getKey(keyPairAlias, keystorePassword.toCharArray());
        return privateKey;
    }
}
