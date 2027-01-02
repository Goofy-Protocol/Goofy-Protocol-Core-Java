package com.masl.goofy_protocol_core.crypto.exceptions;

public class CryptoIdentityNotFound extends Exception {
    public final String handle;

    public CryptoIdentityNotFound(String handle) {
        super("Crypto Identity for \"" + handle + "\" not found.");
        this.handle = handle;
    }
}
