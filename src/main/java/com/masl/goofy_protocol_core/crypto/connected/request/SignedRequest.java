package com.masl.goofy_protocol_core.crypto.connected.request;

import com.masl.goofy_protocol_core.crypto.connected.CryptoIdentity;
import com.masl.goofy_protocol_core.crypto.connected.GenericHandleCrypto;
import com.masl.goofy_protocol_core.crypto.exceptions.CryptoIdentityNotFound;
import com.masl.goofy_protocol_core.crypto.isolated.SecretUtils;
import com.masl.goofy_protocol_core.crypto.isolated.asymm.GlobAsymmCrypto;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;
import java.util.regex.Pattern;

import static com.masl.goofy_protocol_core.crypto.connected.GenericHandleCrypto.DEF_DOMAIN_SEPARATOR;

public record SignedRequest(
        CryptoIdentity.PublicCryptoIdentity identity,
        String signature,
        long uniqueId,
        Instant validUntil,
        String method,
        byte[] pathHash,
        byte[] bodyHash
) {
    public static final byte[] EMPTY_BODY_VAL = new byte[] { 123 };
    public static final int DEF_HASH_SIZE = 256 / 8;
    public static final String DEF_SEPARATOR = "#";
    public static final int DEF_MAX_VALIDITY = 60;

    private static final GlobAsymmCrypto asymmCrypto = new GlobAsymmCrypto();

    public enum SignedRequestValidity {
        VALID,
        MISSING_PARTS,
        INVALID_HASH_SIZE,
        INVALID_TIME,
        INVALID_ID,
        INVALID_CRYPTO_IDENTITY,
        UNUSABLE_CRYPTO_IDENTITY,
        INVALID_SIGNATURE
    }

    public SignedRequestValidity isValid(GenericHandleCrypto handleCrypto, SignedRequestValidator validator) {
        if (handleCrypto == null || validator == null)
            return SignedRequestValidity.MISSING_PARTS;

        // Check general validity
        if (identity == null || signature == null || validUntil == null || method == null || pathHash == null || bodyHash == null)
            return SignedRequestValidity.MISSING_PARTS;
        if (pathHash.length != DEF_HASH_SIZE || bodyHash.length != DEF_HASH_SIZE)
            return SignedRequestValidity.INVALID_HASH_SIZE;

        // Check time based and unique validity
        if (!validator.isValidUntilValid(validUntil))
            return SignedRequestValidity.INVALID_TIME;
        if (!validator.isUniqueIdValid(uniqueId))
            return SignedRequestValidity.INVALID_ID;

        // Check Crypto Identity
        if (!identity.isIdentityValid(handleCrypto))
            return SignedRequestValidity.INVALID_CRYPTO_IDENTITY;

        // Check if identity has been revoked permanently
        if (!identity.isIdentityUsable()) {
            handleCrypto.notifyCryptoIdentityNoLongerUsable(identity);
            return SignedRequestValidity.UNUSABLE_CRYPTO_IDENTITY;

        }

        // Check Signature
        String baseObj =
                method + DEF_SEPARATOR +
                uniqueId + DEF_SEPARATOR +
                validUntil.toEpochMilli() + DEF_SEPARATOR +
                Base64.getUrlEncoder().encodeToString(pathHash) + DEF_SEPARATOR +
                Base64.getUrlEncoder().encodeToString(bodyHash);
        try {
            if (!asymmCrypto.verifyStr(baseObj, signature, identity.getNewestPubKey().serialize()))
                return SignedRequestValidity.INVALID_SIGNATURE;
        } catch (Exception e) {
            return SignedRequestValidity.INVALID_SIGNATURE;
        }

        return SignedRequestValidity.VALID;
    }

    public static SignedRequest fromParts(CryptoIdentity.PrivateCryptoIdentity identity, String method, String path, byte[] body, GenericHandleCrypto handleCrypto) {
        if (body == null || body.length == 0)
            body = EMPTY_BODY_VAL;

        // Check
        if (method == null || path == null)
            throw new IllegalArgumentException("Method and Path must be provided");
        if (handleCrypto == null)
            throw new IllegalArgumentException("HandleCrypto must be provided");

        // Calculate Hash
        byte[] pathHash = SecretUtils.sha256(path);
        byte[] bodyHash = SecretUtils.sha256(body);

        // Get Id and Time
        long uniqueId = new SecureRandom().nextLong();
        Instant validUntil = Instant.now().plusSeconds(DEF_MAX_VALIDITY);

        // Create Signature
        String baseObj =
                method + DEF_SEPARATOR +
                uniqueId + DEF_SEPARATOR +
                validUntil.toEpochMilli() + DEF_SEPARATOR +
                Base64.getUrlEncoder().encodeToString(pathHash) + DEF_SEPARATOR +
                Base64.getUrlEncoder().encodeToString(bodyHash);
        String sig = asymmCrypto.signStr(baseObj, identity.getNewestPrivKey().serialize());

        // Create Signed request
        return new SignedRequest(
                identity.toPublicIdentity(),
                sig,
                uniqueId,
                validUntil,
                method,
                pathHash,
                bodyHash
        );
    }

    public static Map<String, String> fixHeaderCasing(Map<String, String> input) {
        Map<String, String> result = new HashMap<>();
        for (var entry : input.entrySet()) {
            String newName = String.join("-",
                    Arrays.stream(entry.getKey().toLowerCase(Locale.ROOT)
                            .split(Pattern.quote("-")))
                            .map(s -> s.substring(0, 1).toUpperCase(Locale.ROOT) + s.substring(1))
                            .toArray(String[]::new)
            );
            result.put(newName, entry.getValue());
        }
        return result;
    }

    public static boolean hasAllRequestHeaders(Map<String, String> _headers) {
        var headers = fixHeaderCasing(_headers);
        return (headers.containsKey("X-Goofy-Identity-Count") || headers.containsKey("X-Goofy-Handle")) &&
                headers.containsKey("X-Goofy-Signature") &&
                headers.containsKey("X-Goofy-Id") &&
                headers.containsKey("X-Goofy-Valid-Until");
    }

    // This just constructs the object, it still needs to be validated!
    public static SignedRequest fromRequestHeaders(Map<String, String> _headers, String method, String path, byte[] body, GenericHandleCrypto handleCrypto) throws CryptoIdentityNotFound {
        if (body == null || body.length == 0)
            body = EMPTY_BODY_VAL;

        var headers = fixHeaderCasing(_headers);

        // Get Headers
        String identityCountStr = headers.get("X-Goofy-Identity-Count");
        String handleStr = headers.get("X-Goofy-Handle");
        String signature = headers.get("X-Goofy-Signature");
        String uniqueIdStr = headers.get("X-Goofy-Id");
        String validUntilStr = headers.get("X-Goofy-Valid-Until");

        // Check
        if (identityCountStr == null && handleStr == null)
            throw new IllegalArgumentException("EitherX-Goofy-Identity-Count or X-Goofy-Handle must be provided");
        if (signature == null || uniqueIdStr == null || validUntilStr == null)
            throw new IllegalArgumentException("Missing required headers for SignedRequest");
        if (method == null || path == null)
            throw new IllegalArgumentException("Method and Path must be provided");
        if (handleCrypto == null)
            throw new IllegalArgumentException("HandleCrypto must be provided");

        // Parse Crypto Identity
        CryptoIdentity.PublicCryptoIdentity identity;
        if (identityCountStr != null) {
            int identityCount = Integer.parseInt(identityCountStr);
            if (identityCount < 1 || identityCount > CryptoIdentity.PUBLIC_KEYPAIR_INFO_LIMIT)
                throw new IllegalArgumentException("Identity Count has to be be 1 and 100");

            List<CryptoIdentity.PublicKeypairInfo> infos = new ArrayList<>();
            for (int i = 0; i < identityCount; i++) {
                var header = headers.get("X-Goofy-Identity-" + i);
                if (header == null)
                    throw new IllegalArgumentException("Identity Entry Header for " + i + " is missing");

                // TODO: Maybe improve, cause we are wasting space here, but im not sure if i can just put raw JSON strings into http headers
                //       Currently the size is ~1.3x
                var decoded = new String(Base64.getUrlDecoder().decode(header), StandardCharsets.UTF_8);
                infos.add(CryptoIdentity.PublicKeypairInfo.parse(decoded));
            }

            String derivedHandle = handleCrypto.deriveHandle(infos.getFirst().pubKey());
            identity = new CryptoIdentity.PublicCryptoIdentity(derivedHandle, infos);
        } else {
            // Lookup Crypto Identity if needed
            identity = handleCrypto.getCryptoIdentityFromHandle(handleStr);

            // If lookup fails, we fail
            if (identity == null)
                throw new CryptoIdentityNotFound(handleStr);
        }

        // Parse Strings
        long uniqueId = Long.parseLong(uniqueIdStr);
        long validUntilLong = Long.parseLong(validUntilStr);
        Instant validUntil = Instant.ofEpochMilli(validUntilLong);

        // Create Signed request
        return new SignedRequest(
                identity,
                signature,
                uniqueId,
                validUntil,
                method,
                SecretUtils.sha256(path),
                SecretUtils.sha256(body)
        );
    }

    private Map<String, String> toHeaders(boolean useIdentity, String optHandleDomain) {
        Map<String, String> headers = new HashMap<>();

        // Identity or Handle
        if (useIdentity) {
            // Identity Count
            var infos = identity.getAllKeypairInfos();
            headers.put("X-Goofy-Identity-Count", Integer.toString(infos.size()));

            // Identity Entries
            for (int i = 0; i < infos.size(); i++) {
                // TODO: Maybe improve, cause we are wasting space here, but im not sure if i can just put raw JSON strings into http headers
                //       Currently the size is ~1.3x
                var identityBytes = infos.get(i).serialize().getBytes(StandardCharsets.UTF_8);
                headers.put("X-Goofy-Identity-" + i, Base64.getUrlEncoder().encodeToString(identityBytes));
            }
        } else {
            String newHandle = (optHandleDomain == null) ? identity.strippedHandle() : identity.strippedHandle() + DEF_DOMAIN_SEPARATOR + optHandleDomain;
            headers.put("X-Goofy-Handle", newHandle);
        }

        // Signature, Id, Valid Until
        headers.put("X-Goofy-Signature", this.signature);
        headers.put("X-Goofy-Id", Long.toString(this.uniqueId));
        headers.put("X-Goofy-Valid-Until", Long.toString(this.validUntil.toEpochMilli()));

        return headers;
    }


    public static SignedRequest fromRequestHeaders(Map<String, String> headers, String method, String path, GenericHandleCrypto handleCrypto) throws CryptoIdentityNotFound {return fromRequestHeaders(headers, method, path, null, handleCrypto);}
    public static SignedRequest fromParts(CryptoIdentity.PrivateCryptoIdentity identity, String method, String path, GenericHandleCrypto handleCrypto) {return fromParts(identity, method, path, null, handleCrypto);}

    public Map<String, String> toHeadersWithCryptoIdentity() {return toHeaders(true, null);}
    public Map<String, String> toHeadersWithHandle() {return toHeaders(false, null);}
    public Map<String, String> toHeadersWithHandle(String optHandleDomain) {return toHeaders(false, optHandleDomain);}
}
