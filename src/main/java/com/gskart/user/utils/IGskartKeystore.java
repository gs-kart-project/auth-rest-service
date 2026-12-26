package com.gskart.user.utils;

import java.io.IOException;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.security.UnrecoverableKeyException;
import java.security.cert.CertificateException;
import java.security.interfaces.ECPrivateKey;
import java.security.interfaces.ECPublicKey;

public interface IGskartKeystore {
    ECPublicKey readPublicKey() throws CertificateException, KeyStoreException, IOException, NoSuchAlgorithmException;
    ECPrivateKey readPrivateKey() throws CertificateException, KeyStoreException, IOException, NoSuchAlgorithmException, UnrecoverableKeyException;
}
