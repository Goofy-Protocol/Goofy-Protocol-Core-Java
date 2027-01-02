package com.masl.goofy_protocol_core.crypto.connected;

import java.util.List;
import java.util.Map;

public interface HandleCryptoHelper {
    // Word List (Should use the word list defined in the protocol, see HandleCrypto.loadWordListFromResources)
    List<String> loadWordList();

    // Public Split Key -> Handle Cache
    Map<String, String> loadPersistedKeyToHandleMapCache();
    boolean addPersistedKeyToHandleMapping(String pubSplitKey, String handle);

    // (Stripped) Handle -> Crypto Identity Cache
    Map<String, CryptoIdentity.PublicCryptoIdentity> loadPersistedCryptoIdentityCache();
    boolean addPersistedCryptoIdentityEntry(String strippedHandle, CryptoIdentity.PublicCryptoIdentity identity, String optHandleDomain);

    // Lookup Crypto Identity for a handle (which is unknown to the cache, service might look up by asking different servers or return null if no mapping was found)
    // NOTE: The handle might have a domain attached (See Spec)
    CryptoIdentity.PublicCryptoIdentity lookupIdentityForHandleExternally(String handle);

    // Notify unusable crypto identity
    void notifyCryptoIdentityNoLongerUsable(CryptoIdentity.PublicCryptoIdentity identity);
}
