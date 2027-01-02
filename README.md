# Goofy Protocol Core Java
The Java Core for the Goofy Protocol, handling encryption and Identity Handles.

Extracted from my original [repo](https://github.com/marceldobehere/goofy-protocol-fis).


## Plans regarding multiple keypairs for a single identity
The main gripe I have with the current version of the goofy protocol, 
is that your handle is tied to your cryptographic identity.
Of course that is also the core of the goofy protocol and one of the most important strengths!
Alongside the cryptography system being very flexible and easy to add new algorithms, etc.

The problem is what happens when someone gets hold of your private keys, 
manages to crack them with a super computer or even just what if you want 
to switch to a new, different cryptographic algorithm?

Currently, you are screwed and would need to just create an entirely new keypair / identity.
This is far from ideal but was worthy sacrifice for the initial proof of concept for the protocol, especially to not blow up the scope and complexity even more than it already has.

Additionally, its hard to make a system that is compatible with the core of my protocol, 
how can you allow users to change their cryptographic identities without relying on external parties, 
or needing cryptographic timestamps all while avoiding potential spoofing from an attacker that somehow managed to crack your private keys? It's not too easy and the problem has been on the back of my mind for a while now. 

### Planned Solution
The base of my idea is to have a sort of certificate "chain" which goes from your root identity.

So if I have a cryptographic identity and want to change the underlying crypto keys/algos I would use my current keypair to create a sort of certificate that states that all encryption for my current identity should use the new provided cryptographic keys. 

Importantly, this system should not be limited to a single use, your identity should manage switching the internal keypairs several times over a longer duration. Your identity should be as long lived and secure as possible.

### Propagating Changes
To propagate the changes, I can let my FIDS know about them and provide it with the certificate and new keyset. It will then provide this new data to anyone requesting it. This solves the issue for new services, as they will lookup my handle to get the cryptographic information, see a list of all keypairs and use the newest one to do any cryptography when needed.

For services having the old keypair cached, I can either use the new keypairs and hope the service realizes the keys being outdated and queries the FIDS or I could somehow send an update request to the service directly. 

This same idea of a certificate could be used to invalidate the entire crypto keypair without providing a new one. In case your keypair gets hacked and you don't want to continue using this identity or you decide to entirely quit the identity and don't want to leave the possibility of it being cracked someday, you could provide a sort of revocation certificate with no "successor". This would solve your issue.


### Remaining Issue
This system still has a glaring issue: If someone has access to your keypair, what stops them from just making a certificate themselves and switching/disabling your identity before you can do anything about it?
With the current system this is not directly possible and I have been thinking about ways to implement a solution as straight forward as possible. 

You could create a revocation cert and use a cryptographic timestamp on it but then you would have to rely on a third party to see if the revocation certificate timestamp is correct. Additionally the attacker could send their own certificate to servers which don't know you (or you haven't informed of your update) yet and cause chaos that way. So this is not ideal.

### Final Solution
To solve this issue, you can create a revocation certificate with the creation of your keypair and use the certificate together with your keypair to create your cryptographic identity. 

This means creating your keypair, creating a revocation certificate with a secret number, signing that certificate somewhere and using the signature inside the public key and therefore identity/handle derivation. Of course the certificate is added, only the hash so that it cannot be used by anyone but you.

This means that every identity has a unique revocation attached to it and all the things are the core for the identity handle. If someone tries to make their own revocation certificate the public split key and derived handle will diverge and it will look like a completely different user to the services.

It is important for the certificate to has its hash embedded in the user identity and for it to include an adequate amount of random numbers, so that the certificate cannot deterministically be recreated from just having access to the private keys!

### Summary
When creating a keypair, users will also get a revocation certificate that they need to store securely (ideally separated from the keypair). This "root" revocation certificate is your emergency plan in case your identity / private keys get compromised somehow or in case you want to change your cryptographic keypair / algorithm for any other reason.

The certificate allows you to either fully disable your identity or to "change" the keypair / crypto algorithm to a new one, while still keeping your original identity/handle.

This allows users to maintain a single identity securely for as long as they like, without giving up the security of new potential algorithms or having a single point of failure!


## Implementation Plans / TODOs

!!! TODO: When Services send a signed request they should use their own handle + domain so the FIDS or other services can just look them up easily, not needing to transmit the crypto identity every time! should have a standardized endpoint identical for each. Like the general info endpoint or lookup endpoint, maybe just force services to act like a FIDS having the singular endpoint `/fids-api/user/lookup/${handle}` that works for their own identity? 

* [x] Implement the Revocation Certificate in the Core Library
* [ ] Implement the Multiple Keypair & Revocation/Update System
  * [x] Create the CryptoIdentity Classes to manage Revocation/Migrations
  * [x] Inside the Core Library (SignedRequest, etc.)
    * This could use extra headers or lookup methods to get all necessary data.
    * It is important to differentiate between the FIDS and the services, as the services should ideally just look it up on the FIDS and the FIDS should get it from the user directly somehow.
  * [x] Inside the Core and Commons Library, in the places where User Identities matter and their public key gets accessed, the methods should ideally provide a List instead
  * [ ] Potentially the services can try to validate the signed request and if it fails they could try to do a new lookup of the handle and potentially refresh the associated keys.
  * [ ] Inside the Commons Library (Helper Methods, Update Mechanisms, Complete Identity Disabling)
    * It is important that the revocation certificate can only be used once and gets stored so that in the future the cryptographic keys can no longer be used. ideally if the identity is fully locked out, maybe there should be a method to let services know that they could restrict/disable/delete(?) the user
  * [ ] Inside the FIDS and IRC Backend -> Server Identity and how it should be structured / if its needed
    * In general I should look into how that would work for servers&services, especially since they don't have a FIDS so their identity needs to be fully self contained!
    * Also relevant when a service performs a signed request!
  * [ ] Inside the FIDS and IRC Backend
    * [ ] All Instances of `AsymmFullKeyPair identity` should have use a custom class instead (Relevant for frontend!!)
  * [ ] Inside the Spec Document / Relevant Areas
* [ ] Port the changes and updates to the JS Core & Commons Lib
* [ ] Create Frontend Methods/Utils for dealing with E2EE / Symmetrically Encrypted Data
  * Users store private data (e.g. for services) symmetrically encrypted using the private key (or derived)
  * When the main/newest keypair for their identity changes, they should no longer use the old private key to store data, as it could be compromised.
  * This means there needs to be a unified system for storing the data, which supports migrating to newer private keys to keep the stored data secure!
* [ ] Implement the necessary UI in the Frontend of the FIDS to support keypair changing and disabling identities
  * [ ] Big / Easy UI to connect to Services with existing (or new) identity keypairs
    * Should help with the registering process for external services, if the main ones are listed.
    * When creating an identity EXPORT/DOWNLOAD THE REVOCATION CERTIFICATE!!! INFORM THE USER!!!
  * [ ] UI to see all keypairs for the cryptographic identity and be able to validate them
  * [ ] UI to use a revocation certificate to either migrate to a new keypair or to fully disable it. WARN USER!!!
* [ ] Look into the Security / Cryptographic Strength of the Handle Derivation, to see if I can improve it at all, since the bits are kind of limited but the computation time to generate a single handle is rather "large".
  * Does brute forcing identities until your hash starts with x amount of 0s improve it more than increasing the amount of pbkdf2 iterations by a certain amount? What is the difference / how do they compare?
* [ ] Add a system here or in the commons to support cryptographic timestamps. (Similar to AsymmCrypto, etc.)
  * While not necessary for the root revocation certificate, it could be useful for other applications, such as inside post bodies in social media services or with other certificates that are time sensitive.
  * It would be nice to have a standardized interface for these sorts of operations, similar to the sign and verify methods of the asymmetric keypairs. Ideally it would support several providers or at least be extensible for the future.

A Handle lookup should provide a list of all identity keypairs, ideally it should be limited to something, maybe like 100, just to avoid spamming/abuse.


It could be interesting to see if I could link the public split keys and identities and maybe the revocation certificates (if used) to some global key attestation servers (normally for pgp). That could be useful if the system is too fragmented, potentially I could also smuggle information about the FIDS for the identity into it?


I should maybe add other certifications to migrate a user without the root revocation certificate?
If I do that, these types of certificates should not be accepted by the FIDS or Service directly, they should have some type of cooldown duration, like 24h or whatever in case the identity is compromised and an attacker made the certificate. This would give the original user time to use the root revocation certificate.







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