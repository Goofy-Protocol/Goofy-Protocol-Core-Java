package com.masl.goofy_protocol_core.crypto.connected;

import java.util.List;
import java.util.Map;

public class IsolatedHandleHelper implements HandleCryptoHelper {
    @Override
    synchronized public List<String> loadWordList() {
        return HandleCrypto.loadWordListFromResources();
    }

    @Override
    public Map<String, String> loadPersistedKeyToHandleMapCache() {
        return Map.of();
    }

    @Override
    public boolean addPersistedKeyToHandleMapping(String pubSplitKey, String handle) {
        return false;
    }

    @Override
    public Map<String, CryptoIdentity.PublicCryptoIdentity> loadPersistedCryptoIdentityCache() {
        return Map.of();
    }

    @Override
    public boolean addPersistedCryptoIdentityEntry(String strippedHandle, CryptoIdentity.PublicCryptoIdentity identity, String optHandleDomain) {
        return false;
    }

    @Override
    public CryptoIdentity.PublicCryptoIdentity lookupIdentityForHandleExternally(String handle) {
        return null;
    }

    @Override
    public void notifyCryptoIdentityNoLongerUsable(CryptoIdentity.PublicCryptoIdentity identity) {

    }

}
