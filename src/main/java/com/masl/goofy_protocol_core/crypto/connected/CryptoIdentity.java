package com.masl.goofy_protocol_core.crypto.connected;

import com.masl.goofy_protocol_core.crypto.isolated.SecretUtils;
import com.masl.goofy_protocol_core.crypto.isolated.asymm.AsymmCrypto;
import com.masl.goofy_protocol_core.crypto.isolated.asymm.AsymmCryptoType;
import com.masl.goofy_protocol_core.crypto.isolated.asymm.GlobAsymmCrypto;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.JsonNodeFactory;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.regex.Pattern;

import static com.masl.goofy_protocol_core.crypto.connected.GenericHandleCrypto.DEF_DOMAIN_SEPARATOR;

public interface CryptoIdentity {
    int PUBLIC_KEYPAIR_INFO_LIMIT = 100;

    List<PublicKeypairInfo> getAllKeypairInfos();

    // Keypair Infos
    default PublicKeypairInfo getRootKeypairInfo() {
        return getAllKeypairInfos().getFirst();
    }
    default PublicKeypairInfo getNewestKeypairInfo() {
        return getAllKeypairInfos().getLast();
    }

    // Actual Keypairs (Public Split Keys)
    default List<AsymmCrypto.AsymmPubKeyPair> getAllPubKeys() {
        return getAllKeypairInfos().stream().map(PublicKeypairInfo::pubKey).toList();
    }
    default AsymmCrypto.AsymmPubKeyPair getRootPubKey() {
        return getAllPubKeys().getFirst();
    }
    default AsymmCrypto.AsymmPubKeyPair getNewestPubKey() {
        return getAllPubKeys().getLast();
    }

    @SuppressWarnings("BooleanMethodIsAlwaysInverted")
    default boolean isIdentityUsable() {
        return getNewestKeypairInfo().usedRevocationCert == null;
    }

    // Verification
    boolean isIdentityValid(GenericHandleCrypto handleCrypto);


    // TODO: Test
    // Keypairs can either be fully revoked (assume that no more cryptography with this keypair is safe) by only providing the revocation certificate
    // Or they can inform the parties that there is a "successor" keypair, which should be used for the provided identity/handle
    // This record contains all fields needed to express such a keypair "migration" and should only be used in tandem with the revocation certificate
    record KeypairMigrationCertificate(
            byte[] successorPubKeyHash, // A hash of the serialized successor public key
            byte[] signature, // The signature of the hash, signed with the previous keypair
            AsymmCryptoType sigType // the signature type (based on the keypair)
    ) {
        public static String MIGRATION_CERT_DELIMITER = ".";

        // Create a new Migration Certificate for a given successor Keypair
        public static KeypairMigrationCertificate create(AsymmCrypto.AsymmPrivKeyPair ogPrivKey, AsymmCrypto.AsymmPubKeyPair successorPubKey, AsymmCrypto crypto) {
            byte[] hash = SecretUtils.sha256(successorPubKey.serialize());
            byte[] sig = crypto.sign(hash, ogPrivKey.sigKey(), ogPrivKey.type());
            return new KeypairMigrationCertificate(hash, sig, ogPrivKey.type());
        }

        public boolean validate(AsymmCrypto.AsymmPubKeyPair ogPubKey, AsymmCrypto.AsymmPubKeyPair successorPubKey, AsymmCrypto crypto) {
            byte[] hash = SecretUtils.sha256(successorPubKey.serialize());
            if (!Arrays.equals(successorPubKeyHash, hash))
                return false;

            return crypto.verify(successorPubKeyHash, signature, ogPubKey.sigKey(), sigType);
        }

        public String serialize() {
            return "MIGRATE" + MIGRATION_CERT_DELIMITER + sigType.toString() +
                    MIGRATION_CERT_DELIMITER + Base64.getUrlEncoder().encodeToString(successorPubKeyHash) +
                    MIGRATION_CERT_DELIMITER + Base64.getUrlEncoder().encodeToString(signature);
        }

        public static KeypairMigrationCertificate parse(String value) {
            String[] parts = value.split(Pattern.quote(MIGRATION_CERT_DELIMITER));
            if (parts.length != 4)
                throw new IllegalArgumentException("Invalid migration cert format");
            if (!parts[0].equals("MIGRATE"))
                throw new IllegalArgumentException("Invalid migration cert");

            AsymmCryptoType type = AsymmCryptoType.valueOf(parts[1]);

            byte[] successorPubKeyHash = Base64.getUrlDecoder().decode(parts[2]);
            if (successorPubKeyHash.length != 32)
                throw new IllegalArgumentException("Revocation Certificate Hash should be sha256!");

            byte[] signature = Base64.getUrlDecoder().decode(parts[3]);
            return new KeypairMigrationCertificate(successorPubKeyHash, signature, type);
        }
    }


    // TODO: Test
    // A record containing all relevant information for a single keypair, a user has one main keypair (usually the root) linked to their handle/identity
    // But there are cases where users need to migrate to new a new keypair or fully revoke their identity.
    // To keep track of all the potential data, it is collected inside this record
    // The revocation certificate is optional, the keypair migration cert is also optional but can only be present ALONGSIDE a revocation certificate !!!
    record PublicKeypairInfo(
            AsymmCrypto.AsymmPubKeyPair pubKey, // The Public Keypair
            AsymmCrypto.RevocationCertificate usedRevocationCert, // (If used) the Revocation Certificate, disabling any further use of the keypair
            KeypairMigrationCertificate keypairMigrationCert // (If provided) A migration certificate signed with the keypair declaring a keypair as the next "successor"
    ) {
        final static JsonNodeFactory factory = JsonNodeFactory.instance;
        final static ObjectMapper mapper = new ObjectMapper();

        // Using a JSON object since all fields already have string serializations, adding another layer would either overcomplicate it or waste space
        public String serialize() {
            var obj = factory.objectNode();
            obj.put("pubKey", pubKey.serialize());
            if (usedRevocationCert != null)
                obj.put("usedRevocationCert", usedRevocationCert.serialize());
            if (keypairMigrationCert != null)
                obj.put("keypairMigrationCert", keypairMigrationCert.serialize());
            return obj.toString();
        }

        public static PublicKeypairInfo parse(String str) {
            var obj = mapper.readTree(str);
            if (obj == null || !obj.isObject())
                throw new IllegalArgumentException("Expected a JSON object");

            var pubKeyNode = obj.get("pubKey");
            if (pubKeyNode == null || !pubKeyNode.isString())
                throw new IllegalArgumentException("Missing or invalid pubKey");

            var revocationNode = obj.get("usedRevocationCert");
            var migrationNode = obj.get("keypairMigrationCert");

            var pubKey = AsymmCrypto.AsymmPubKeyPair.parse(pubKeyNode.stringValue());

            var revocation = revocationNode == null || revocationNode.isNull() ? null :
                    AsymmCrypto.RevocationCertificate.parse(revocationNode.stringValue());

            var migration = migrationNode == null || migrationNode.isNull() ? null :
                    KeypairMigrationCertificate.parse(migrationNode.stringValue());

            if (migration != null && revocation == null)
                throw new IllegalArgumentException("Migration Certificate needs to be together with a revocation certificate!");

            return new PublicKeypairInfo(pubKey, revocation, migration);
        }

        // Could be improved, but oh well
        public static ArrayNode serializeList(List<PublicKeypairInfo> infos) {
            var arr = factory.arrayNode();
            for (var info : infos)
                arr.add(info.serialize());
            return arr;
        }

        // Could be improved, but oh well
        public static List<PublicKeypairInfo> parseList(ArrayNode node) {
            if (node == null)
                throw new IllegalArgumentException("node is null");

            List<PublicKeypairInfo> infos = new ArrayList<>();
            for (var item : node) {
                if (item == null || !item.isString())
                    throw new IllegalArgumentException("Expected each array element to be a JSON string");

                infos.add(PublicKeypairInfo.parse(item.stringValue()));
            }
            return infos;
        }
    }


    // TODO: Test
    // A record containing all relevant information that is needed to deal with a cryptographic identity associated with a handle
    // This should be used in most places, for example signed requests, cryptography operations, etc. ensuring the right keypair is used
    // Not all information will always be provided with every request, it may need to be persisted locally or routinely queried from the FIDS of the user
    record PublicCryptoIdentity(
            String strippedHandle, // does not contain the domain part
            List<PublicKeypairInfo> keypairInfos // First Entry is the root entry, Last Entry is the newest keypair, the order is important as it builds a chain!
    ) implements CryptoIdentity {
        private final static GlobAsymmCrypto crypto = new GlobAsymmCrypto();
        final static JsonNodeFactory factory = JsonNodeFactory.instance;
        final static ObjectMapper mapper = new ObjectMapper();

        public static PublicCryptoIdentity createSimple(String fullHandle, AsymmCrypto.AsymmFullKeyPair keypair) {
            return createSimple(fullHandle, keypair.pub());
        }

        public static PublicCryptoIdentity createSimple(String fullHandle, AsymmCrypto.AsymmPubKeyPair pubKey) {
            // Extract Handle Parts
            String strippedHandle = GenericHandleCrypto.stripPotentialDomainFromHandle(fullHandle);
            PublicKeypairInfo info = new PublicKeypairInfo(pubKey, null, null);
            return new PublicCryptoIdentity(strippedHandle, List.of(info));
        }

        @Override
        public boolean isIdentityValid(GenericHandleCrypto handleCrypto) {
            // Check Size 1 - 100 entries
            if (keypairInfos == null || keypairInfos.isEmpty() || keypairInfos().size() > PUBLIC_KEYPAIR_INFO_LIMIT)
                return false;

            // Check if the first keypair is valid
            var rootKeypair = getRootKeypairInfo();
            if (!crypto.checkPublicSplitKey(rootKeypair.pubKey.serialize()))
                return false;

            // Check if the first keypair derives the stripped handle
            if (!handleCrypto.verifyKeyAndHandle(rootKeypair.pubKey, strippedHandle))
                return false;

            // Check all non-last keypair infos
            for (int i = 0; i < keypairInfos.size() - 1; i++) {
                var currKeypair = keypairInfos.get(i);
                var nextKeypair = keypairInfos.get(i + 1);

                // Check Public Key
                if (!crypto.checkPublicSplitKey(currKeypair.pubKey.serialize()))
                    return false;

                // Needs to have a revocation cert and a migration cert
                if (currKeypair.usedRevocationCert == null || currKeypair.keypairMigrationCert == null)
                    return false;

                // Check Revocation Cert
                if (!crypto.checkRevocationCert(currKeypair.pubKey.serialize(), currKeypair.usedRevocationCert.serialize()))
                    return false;

                // Check Migration Cert
                if (!crypto.checkKeypairMigrationCert(currKeypair.pubKey.serialize(), nextKeypair.pubKey.serialize(), currKeypair.keypairMigrationCert.serialize()))
                    return false;
            }

            // Check last / only keypair info
            var newestKeypair = getNewestKeypairInfo();

            // Check Public Key
            if (!crypto.checkPublicSplitKey(newestKeypair.pubKey.serialize()))
                return false;

            // Should either have a revocation cert or nothing at all, since it is the last entry
            if (newestKeypair.keypairMigrationCert != null)
                return false;

            // Check potential Revocation Cert
            if (newestKeypair.usedRevocationCert != null)
                return crypto.checkRevocationCert(newestKeypair.pubKey.serialize(), newestKeypair.usedRevocationCert.serialize());

            return true;
        }

        @Override
        public List<PublicKeypairInfo> getAllKeypairInfos() {
            return keypairInfos;
        }

        // Using a JSON object since all fields already have string serializations, adding another layer would either overcomplicate it or waste space
        public String serialize() {
            var obj = factory.objectNode();
            obj.put("handle", strippedHandle);
            obj.set("keypairInfos", PublicKeypairInfo.serializeList(keypairInfos));
            return obj.toString();
        }

        public static PublicCryptoIdentity parse(String str) {
            var obj = mapper.readTree(str);
            if (obj == null || !obj.isObject())
                throw new IllegalArgumentException("Expected a JSON object");

            // Get Handle Field
            var handleNode = obj.get("handle");
            if (handleNode == null || !handleNode.isString())
                throw new IllegalArgumentException("Missing or invalid handle");
            String handle = handleNode.stringValue();

            // Parse Keypair Infos
            var keypairInfosNode = obj.get("keypairInfos");
            if (keypairInfosNode == null || !keypairInfosNode.isArray())
                throw new IllegalArgumentException("Missing or invalid keypairInfos");
            var keypairInfos = PublicKeypairInfo.parseList((ArrayNode) keypairInfosNode);

            // Check Size
            if (keypairInfos.isEmpty() || keypairInfos.size() > PUBLIC_KEYPAIR_INFO_LIMIT)
                throw new IllegalArgumentException("keypairInfos size must be between 1 and 100");

            return new PublicCryptoIdentity(handle, keypairInfos);
        }
    }

    // This is a record used when creating a new private crypto identity or applying a migration
    // It contains the normal identity alongside the generated revocation certificate
    // THE REVOCATION CERT SHOULD BE STORED SEPARATELY FROM THE CRYPTO IDENTITY,
    // as it should ONLY be used for revocations or migrations
    // DO NOT STORE THIS RECORD, ONLY USE IT IN PASSING!
    record PrivateCryptoIdentityWithRevocationCert(PrivateCryptoIdentity identity, AsymmCrypto.RevocationCertificate GENERATED_REVOCATION_CERT) {

    }

    // TODO: Test
    // A record containing all relevant information that is needed to deal with a cryptographic identity associated with a handle
    // This record also includes the private keys so this should be stored (encrypted) inside the FIDS for example
    // Using this record the user can safely create signed requests, encrypt data, read encrypted data and also create the public crypto identity parts
    record PrivateCryptoIdentity(
            String strippedHandle, // does not contain the domain part
            String optHandleDomain, // is not necessary, makes sense to have though
            List<PublicKeypairInfo> keypairInfos, // First Entry is the root entry, Last Entry is the newest keypair, the order is important as it builds a chain!
            List<AsymmCrypto.AsymmPrivKeyPair> privKeys // Same order as the keypairInfos field, just with the private key counterpart
    ) implements CryptoIdentity {
        private final static GlobAsymmCrypto crypto = new GlobAsymmCrypto();
        final static JsonNodeFactory factory = JsonNodeFactory.instance;
        final static ObjectMapper mapper = new ObjectMapper();

        public static PrivateCryptoIdentityWithRevocationCert createSimple(String fullHandle, AsymmCrypto.AsymmFullKeyPair keypair) {
            // Extract Handle Parts
            String strippedHandle = GenericHandleCrypto.stripPotentialDomainFromHandle(fullHandle);
            String optHandleDomain = GenericHandleCrypto.getPotentialDomainFromHandle(fullHandle);

            PublicKeypairInfo info = new PublicKeypairInfo(keypair.pub(), null, null);
            var identity = new PrivateCryptoIdentity(strippedHandle, optHandleDomain, List.of(info), List.of(keypair.priv()));
            assert keypair.revCert() != null;
            return new PrivateCryptoIdentityWithRevocationCert(identity, keypair.revCert());
        }

        // This will attach a new keypair, a generated migration cert and the revocation cert
        // This will make the newest keypair no longer usable once transmitted
        // Instead the provided keypair will be the newest keypair and should be used from now on
        // Use with caution, as the older keypairs will no longer work!
        public PrivateCryptoIdentityWithRevocationCert withMigration(AsymmCrypto.AsymmFullKeyPair newKeypair, AsymmCrypto.RevocationCertificate oldRevocationCert) {
            if (!isIdentityUsable())
                throw new IllegalArgumentException("Identity can no longer be used!");

            var lastInfo = getNewestKeypairInfo();
            if (!crypto.checkRevocationCert(lastInfo.pubKey.serialize(), oldRevocationCert.serialize()))
                throw new IllegalArgumentException("Revocation Cert is not valid for newest Public Key!");

            var migrationCert = crypto.generateKeypairMigrationCert(getNewestPrivKey().serialize(), newKeypair.pub().serialize());

            var newKeypairInfos = new ArrayList<>(keypairInfos);
            newKeypairInfos.set(keypairInfos.size(), new PublicKeypairInfo(lastInfo.pubKey, oldRevocationCert, migrationCert));
            newKeypairInfos.add(new PublicKeypairInfo(newKeypair.pub(), null, null));

            var newPrivKeys = new ArrayList<>(privKeys);
            newPrivKeys.add(newKeypair.priv());

            var identity = new PrivateCryptoIdentity(strippedHandle, optHandleDomain, newKeypairInfos, newPrivKeys);
            assert newKeypair.revCert() != null;
            return new PrivateCryptoIdentityWithRevocationCert(identity, newKeypair.revCert());
        }

        // This will attach the revocation certificate to the last keypairInfo entry,
        // Sending the public Version of this Record with the revocation certificate
        // WILL make the cryptographic identity and all keypairs no longer usable!
        // Use with caution, there is no reverting it, once its sent
        public PrivateCryptoIdentity withCompleteRevocation(AsymmCrypto.RevocationCertificate revocationCert) {
            if (!isIdentityUsable())
                throw new IllegalArgumentException("Identity can no longer be used!");

            var lastInfo = getNewestKeypairInfo();
            if (!crypto.checkRevocationCert(lastInfo.pubKey.serialize(), revocationCert.serialize()))
                throw new IllegalArgumentException("Revocation Cert is not valid for newest Public Key!");

            var newKeypairInfos = new ArrayList<>(keypairInfos);
            newKeypairInfos.set(keypairInfos.size(), new PublicKeypairInfo(lastInfo.pubKey, revocationCert, null));

            return new PrivateCryptoIdentity(strippedHandle, optHandleDomain, newKeypairInfos, privKeys);
        }


        public PublicCryptoIdentity toPublicIdentity() {
            return new PublicCryptoIdentity(strippedHandle, keypairInfos);
        }

        @Override
        public boolean isIdentityValid(GenericHandleCrypto handleCrypto) {
            // Check Size 1 - 100 entries
            if (keypairInfos == null || keypairInfos.isEmpty() || keypairInfos().size() > PUBLIC_KEYPAIR_INFO_LIMIT || keypairInfos.size() != privKeys().size())
                return false;

            // Check priv keys
            // TODO: Implement ig, tho normally the parsing takes care of it, maybe do a test enc/dec

            // Check everything else via the PublicCryptoIdentity
            return toPublicIdentity().isIdentityValid(handleCrypto);
        }

        @Override
        public List<PublicKeypairInfo> getAllKeypairInfos() {
            return keypairInfos;
        }

        // This does not provide the revokation certificates!
        public List<AsymmCrypto.AsymmFullKeyPair> getAllFullKeypairs() {
            assert keypairInfos.size() == privKeys.size();
            List<AsymmCrypto.AsymmFullKeyPair> res = new ArrayList<>();
            for (int i = 0; i < keypairInfos.size(); i++)
                res.add(new AsymmCrypto.AsymmFullKeyPair(keypairInfos.get(i).pubKey, privKeys.get(i), null));
            return res;
        }

        public AsymmCrypto.AsymmPrivKeyPair getNewestPrivKey() {
            return privKeys.getLast();
        }

        public AsymmCrypto.AsymmPrivKeyPair getRootPrivKey() {
            return privKeys.getLast();
        }

        // Using a JSON object since all fields already have string serializations, adding another layer would either overcomplicate it or waste space
        public String serialize() {
            var privKeyArr = factory.arrayNode();
            for (var privKey : privKeys)
                privKeyArr.add(privKey.serialize());

            var obj = factory.objectNode();
            obj.put("handle", strippedHandle + (optHandleDomain == null ? "" : DEF_DOMAIN_SEPARATOR + optHandleDomain));
            obj.set("keypairInfos", PublicKeypairInfo.serializeList(keypairInfos));
            obj.set("privKeys", privKeyArr);

            return obj.toString();
        }

        public static PrivateCryptoIdentity parse(String str) {
            var obj = mapper.readTree(str);
            if (obj == null || !obj.isObject())
                throw new IllegalArgumentException("Expected a JSON object");

            // Get Handle Field
            var handleNode = obj.get("handle");
            if (handleNode == null || !handleNode.isString())
                throw new IllegalArgumentException("Missing or invalid handle");

            // Extract Handle Parts
            String handle = handleNode.stringValue();
            String strippedHandle = GenericHandleCrypto.stripPotentialDomainFromHandle(handle);
            String optHandleDomain = GenericHandleCrypto.getPotentialDomainFromHandle(handle);

            // Parse Keypair Infos
            var keypairInfosNode = obj.get("keypairInfos");
            if (keypairInfosNode == null || !keypairInfosNode.isArray())
                throw new IllegalArgumentException("Missing or invalid keypairInfos");
            var keypairInfos = PublicKeypairInfo.parseList((ArrayNode) keypairInfosNode);

            // Get Priv Keys Field
            var privKeysNode = obj.get("privKeys");
            if (privKeysNode == null || !privKeysNode.isArray())
                throw new IllegalArgumentException("Missing or invalid privKeys");

            // Get Priv Keys
            List<AsymmCrypto.AsymmPrivKeyPair> privKeys = new ArrayList<>();
            for (var item : privKeysNode) {
                if (item == null || !item.isString())
                    throw new IllegalArgumentException("Expected each private key to be a JSON string");

                privKeys.add(AsymmCrypto.AsymmPrivKeyPair.parse(item.stringValue()));
            }

            // Check Size
            if (keypairInfos.size() != privKeys.size())
                throw new IllegalArgumentException("keypairInfos and privKeys must have the same size");

            return new PrivateCryptoIdentity(strippedHandle, optHandleDomain, keypairInfos, privKeys);
        }
    }
}
