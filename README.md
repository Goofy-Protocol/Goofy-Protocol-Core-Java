# Goofy Protocol Core Java
The Java Core for the Goofy Protocol, handling encryption and Identity Handles.

Extracted from my original [repo](https://github.com/marceldobehere/goofy-protocol-fis).

## Add as dependency
You can copy the maven dependency [here](https://central.sonatype.com/artifact/systems.rocc.goofy-protocol/goofy-protocol-core).

## Build
Build it using `mvn clean install`.

This will also run the unit tests.

## Publish
I publish using `mvn -Pdeployment clean deploy`

## Performance testing
You can run the tests inside `CryptoPerfTests.java` to check the performance on your machine. 
These are disabled by default, as they take ~15 minutes.

You will find the performance tests result inside the `build/reports` directory.

## Information

### Cryptography
The Core Library supports the main crypto algos outlined in the Goofy Protocol, which currently are:
* Symmetric
  * AES-128-GCM
  * AES-196-GCM
  * AES-256-GCM (**Recommended**)
  * ChaCha20 (**Recommended**)
* Asymmetric 
  * RSA 2048
  * RSA 3072 (**Recommended**)
  * RSA 4096 (**Recommended**)
  * EC_P256
  * EC_P384
  * EC_C25519 (**Recommended**)
  * ML-KEM (512) + ML-DSA (44)
  * ML-KEM (768) + ML-DSA (65)
  * ML-KEM (1024) + ML-DSA (87)