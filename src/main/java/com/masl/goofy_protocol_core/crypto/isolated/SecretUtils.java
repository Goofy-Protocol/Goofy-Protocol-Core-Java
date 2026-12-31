package com.masl.goofy_protocol_core.crypto.isolated;

import lombok.extern.slf4j.Slf4j;

import javax.crypto.SecretKeyFactory;
import javax.crypto.spec.PBEKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.spec.KeySpec;
import java.util.Arrays;

@Slf4j
public class SecretUtils {
    public static final String ENC_DELIMITER = ".";
    public static final int DEFAULT_ITERATIONS = 100_000;
    public static final String DEFAULT_DETERMINISTIC_SALT = "Goofy Protocol Default Salt";

    public static final int DEFAULT_HANDLE_ROOT_ITERATIONS = 300_000;
    public static final int DEFAULT_HANDLE_WORD_ITERATIONS = 50_000;
    public static final String DEFAULT_HANDLE_ROOT_SALT = "Goofy Protocol Root Salt";
    public static final String DEFAULT_HANDLE_WORD_SALT = "Goofy Protocol Derived Word Salt";

    public static byte[] symmSecretFromSecret(String secret, String salt, int size) {
        return symmSecretFromSecret(secret, salt, size, DEFAULT_ITERATIONS);
    }

    public static byte[] symmSecretFromSecret(String secret, String salt, int size, int iterations) {
        try {
            SecretKeyFactory factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256");
            KeySpec spec = new PBEKeySpec(secret.toCharArray(), salt.getBytes(), iterations, size);
            return factory.generateSecret(spec).getEncoded();
        } catch (Exception e) {
            log.error("Error generating symmetric secret from secret: {}", e.getMessage(), e);
            return null;
        }
    }

    public static byte[] sha256(String input) {
        return sha256(input.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] sha256(byte[] input) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            return digest.digest(input);
        } catch (Exception e) {
            log.error("Error generating SHA-256 hash: {}", e.getMessage(), e);
            return null;
        }
    }

    public static byte[] concatByteArrays(byte[]...arrays)
    {
        int totalLength = Arrays.stream(arrays).mapToInt(array -> array.length).sum();
        byte[] result = new byte[totalLength];

        int offset = 0;
        for (byte[] array : arrays) {
            System.arraycopy(array, 0, result, offset, array.length);
            offset += array.length;
        }

        return result;
    }

    public static boolean byteArrayStartsWith(byte[] array, byte[] prefix) {
        if (array == null || prefix == null || prefix.length > array.length)
            return false;

        for (int i = 0; i < prefix.length; i++)
            if (array[i] != prefix[i])
                return false;

        return true;
    }
}
