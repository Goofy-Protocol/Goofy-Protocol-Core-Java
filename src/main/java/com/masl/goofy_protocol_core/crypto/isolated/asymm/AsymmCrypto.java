package com.masl.goofy_protocol_core.crypto.isolated.asymm;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.regex.Pattern;

import static com.masl.goofy_protocol_core.crypto.isolated.SecretUtils.*;

public interface AsymmCrypto {
    String REVOCATION_CERT_START = "[ROOT REVOKE PUBLIC KEY]";
    byte[] REVOCATION_CERT_START_BYTES = REVOCATION_CERT_START.getBytes(StandardCharsets.UTF_8);
    byte[] REVOCATION_CERT_MIDDLE_BYTE = new byte[] {(byte)0x37};
    int REVOCATION_CERT_RND_SECRET_SIZE = 64;
    String REVOCATION_CERT_DELIMITER = ".";

    List<AsymmCryptoType> getTypes();
    boolean checkPubKeyPair(AsymmPubKeyPair pubKeyPair, AsymmCryptoType type);
    AsymmFullKeyPair generateKeypair(AsymmCryptoType type);

    byte[] encrypt(byte[] data, byte[] pubEncKey, AsymmCryptoType type);
    byte[] decrypt(byte[] data, byte[] privEncKey, AsymmCryptoType type);

    byte[] sign(byte[] data, byte[] privSigKey, AsymmCryptoType type);
    boolean verify(byte[] data, byte[] sig, byte[] pubSigKey, AsymmCryptoType type);

    // REV_CERT -> Revocation Certificate
    // PUB.[TYPE].[SIG KEY].[ENC KEY].[REV_CERT HASH].[ENC + REV_CERT SIG]
    record AsymmPubKeyPair(byte[] sigKey, byte[] encKey, byte[] revCertHash, byte[] encSig, AsymmCryptoType type) {
        public static AsymmPubKeyPair parse(String value) {
            String[] parts = value.split(Pattern.quote(ENC_DELIMITER));
            if (parts.length != 6)
                throw new IllegalArgumentException("Invalid split key format");
            if (!parts[0].equals("PUB"))
                throw new IllegalArgumentException("Invalid split key type");

            byte[] revCertHash = Base64.getUrlDecoder().decode(parts[4]);
            if (revCertHash.length != 32)
                throw new IllegalArgumentException("Revocation Certificate Hash should be sha256!");

            AsymmCryptoType type = AsymmCryptoType.valueOf(parts[1]);
            byte[] sigKey = Base64.getUrlDecoder().decode(parts[2]);
            byte[] encSig = Base64.getUrlDecoder().decode(parts[5]);
            if (parts[3].equals("X")) {
                return new AsymmPubKeyPair(sigKey, sigKey, revCertHash, encSig, type);
            } else {
                byte[] encKey = Base64.getUrlDecoder().decode(parts[3]);
                return new AsymmPubKeyPair(sigKey, encKey, revCertHash, encSig, type);
            }
        }

        public String serialize() {
            if (Arrays.equals(sigKey, encKey))
                return "PUB" + ENC_DELIMITER + type.toString() +
                        ENC_DELIMITER + Base64.getUrlEncoder().encodeToString(sigKey) +
                        ENC_DELIMITER + "X" +
                        ENC_DELIMITER + Base64.getUrlEncoder().encodeToString(revCertHash) +
                        ENC_DELIMITER + Base64.getUrlEncoder().encodeToString(encSig);
            return "PUB" + ENC_DELIMITER + type.toString() +
                    ENC_DELIMITER + Base64.getUrlEncoder().encodeToString(sigKey) +
                    ENC_DELIMITER + Base64.getUrlEncoder().encodeToString(encKey) +
                    ENC_DELIMITER + Base64.getUrlEncoder().encodeToString(revCertHash) +
                    ENC_DELIMITER + Base64.getUrlEncoder().encodeToString(encSig);
        }

        @SuppressWarnings("BooleanMethodIsAlwaysInverted")
        public boolean isSigValid(AsymmCrypto crypto) {
            return crypto.verify(concatByteArrays(encKey, revCertHash), encSig, sigKey, type);
        }

        public boolean isRootRevocationCertValid(RevocationCertificate revCert, AsymmCrypto crypto) {
            if (revCert == null || !isSigValid(crypto))
                return false;

            if (!Arrays.equals(revCert.pubSigKey, sigKey) || revCert.sigType != type)
                return false;

            byte[] hash = sha256(revCert.certSig);
            if (hash == null || !Arrays.equals(hash, revCertHash))
                return false;

            byte[] revCertBytes = revCert.getCertBytes();
            return crypto.verify(revCertBytes, revCert.certSig, sigKey, type);
        }
    }

    // Revocation Certificate should not be included here and be kept externally to avoid compromise
    // PRIV.[TYPE].[SIG KEY].[ENC KEY]
    record AsymmPrivKeyPair(byte[] sigKey, byte[] encKey, AsymmCryptoType type) {
        public static AsymmPrivKeyPair parse(String value) {
            String[] parts = value.split(Pattern.quote(ENC_DELIMITER));
            if (parts.length != 4)
                throw new IllegalArgumentException("Invalid split key format");
            if (!parts[0].equals("PRIV"))
                throw new IllegalArgumentException("Invalid split key type");
            AsymmCryptoType type = AsymmCryptoType.valueOf(parts[1]);
            byte[] sigKey = Base64.getUrlDecoder().decode(parts[2]);
            if (parts[3].equals("X")) {
                return new AsymmPrivKeyPair(sigKey, sigKey, type);
            } else {
                byte[] encKey = Base64.getUrlDecoder().decode(parts[3]);
                return new AsymmPrivKeyPair(sigKey, encKey, type);
            }
        }

        public String serialize() {
            if (Arrays.equals(sigKey, encKey))
                return "PRIV" + ENC_DELIMITER + type.toString() +
                        ENC_DELIMITER + Base64.getUrlEncoder().encodeToString(sigKey) +
                        ENC_DELIMITER + "X";

            return "PRIV" + ENC_DELIMITER + type.toString() +
                    ENC_DELIMITER + Base64.getUrlEncoder().encodeToString(sigKey) +
                    ENC_DELIMITER + Base64.getUrlEncoder().encodeToString(encKey);
        }
    }

    // Revocation Certificate should only be included here when generated so it can be exported, otherwise it should be null and never used!
    record AsymmFullKeyPair(AsymmPubKeyPair pub, AsymmPrivKeyPair priv, RevocationCertificate revCert) {
        public static AsymmFullKeyPair fromParts(byte[] pubSigKey, byte[] pubEncKey, byte[] privSigKey, byte[] privEncKey, AsymmCrypto crypto, AsymmCryptoType type) {
            AsymmPrivKeyPair priv = new AsymmPrivKeyPair(privSigKey, privEncKey, type);

            RevocationCertificate revCert = RevocationCertificate.create(pubSigKey, priv, crypto);
            byte[] revCertHash = sha256(revCert.certSig);

            byte[] encSig = crypto.sign(concatByteArrays(pubEncKey, revCertHash), privSigKey, type);
            AsymmPubKeyPair pub = new AsymmPubKeyPair(pubSigKey, pubEncKey, revCertHash, encSig, type);
            return new AsymmFullKeyPair(pub, priv, revCert);
        }

        public static AsymmFullKeyPair fromParts(String pubSplitKey, String privSplitKey) {
            return new AsymmFullKeyPair(AsymmPubKeyPair.parse(pubSplitKey), AsymmPrivKeyPair.parse(privSplitKey), null);
        }

        // TODO: Remove?
//        public boolean isRootRevocationCertValid(AsymmCrypto crypto) {
//            if (revCert == null)
//                return false;
//
//            return pub.isRootRevocationCertValid(revCert, crypto);
//        }
    }

    // Actual revocation certificate object
    // REVOKE.[SIG TYPE].[CERT BYTES].[CERT SIG]
    record RevocationCertificate(byte[] pubSigKey, byte[] secretRnd, byte[] certSig, AsymmCryptoType sigType) {
        public static RevocationCertificate create(byte[] pubSigKey, AsymmPrivKeyPair priv, AsymmCrypto crypto) {
            // Generate Random Value
            byte[] random = new byte[REVOCATION_CERT_RND_SECRET_SIZE];
            new SecureRandom().nextBytes(random);

            // Create Signature and return
            byte[] certSig = crypto.sign(getCertBytes(pubSigKey, random), priv.sigKey, priv.type);
            return new RevocationCertificate(pubSigKey, random, certSig, priv.type);
        }


        // Does not include the signature as it's only the cert bytes
        public static byte[] getCertBytes(byte[] pubSigKey, byte[] secretRnd) {
            return concatByteArrays(REVOCATION_CERT_START_BYTES, secretRnd, REVOCATION_CERT_MIDDLE_BYTE, pubSigKey);
        }

        public byte[] getCertBytes() {
            return getCertBytes(pubSigKey, secretRnd);
        }


        // Includes the cert bytes and signature
        // When revoking a public key, this string should be used
        public String serialize() {
            return "REVOKE" + REVOCATION_CERT_DELIMITER + sigType.toString() +
                    REVOCATION_CERT_DELIMITER + Base64.getUrlEncoder().encodeToString(getCertBytes()) +
                    REVOCATION_CERT_DELIMITER + Base64.getUrlEncoder().encodeToString(certSig);
        }

        public static RevocationCertificate parse(String str) {
            if (str == null)
                throw new IllegalArgumentException("Certificate must not be null");

            String[] parts = str.split(Pattern.quote(REVOCATION_CERT_DELIMITER));
            if (parts.length != 4)
                throw new IllegalArgumentException("Invalid revocation certificate format");
            if (!parts[0].equals("REVOKE"))
                throw new IllegalArgumentException("Invalid revocation certificate type");

            // Decode Parts
            AsymmCryptoType sigType = AsymmCryptoType.valueOf(parts[1]);
            byte[] certBytes = Base64.getUrlDecoder().decode(parts[2]);
            byte[] certSig = Base64.getUrlDecoder().decode(parts[3]);

            // Calculate Offsets
            int secretOffset = REVOCATION_CERT_START_BYTES.length;
            int middleOffset = secretOffset + REVOCATION_CERT_RND_SECRET_SIZE;
            int pubKeyOffset = middleOffset + REVOCATION_CERT_MIDDLE_BYTE.length;

            // Check Bounds, Start and Middle Byte
            if (certBytes.length <= pubKeyOffset)
                throw new IllegalArgumentException("Invalid certificate bytes");
            if (!byteArrayStartsWith(certBytes, REVOCATION_CERT_START_BYTES))
                throw new IllegalArgumentException("Invalid certificate prefix");
            if (certBytes[middleOffset] != REVOCATION_CERT_MIDDLE_BYTE[0])
                throw new IllegalArgumentException("Invalid certificate delimiter");

            // Extract Parts of CertBytes and return complete cert
            byte[] secretRnd = Arrays.copyOfRange(certBytes, secretOffset, middleOffset);
            byte[] pubSigKey = Arrays.copyOfRange(certBytes, pubKeyOffset, certBytes.length);
            // TODO: Could check validity of the public key, though doesn't matter too much?
            return new RevocationCertificate(pubSigKey, secretRnd, certSig, sigType);
        }
    }
}

