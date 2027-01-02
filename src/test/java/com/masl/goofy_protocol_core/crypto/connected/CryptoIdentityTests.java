package com.masl.goofy_protocol_core.crypto.connected;

import com.masl.goofy_protocol_core.crypto.connected.request.BasicRequestValidator;
import com.masl.goofy_protocol_core.crypto.connected.request.SignedRequest;
import com.masl.goofy_protocol_core.crypto.connected.request.SignedRequestValidator;
import com.masl.goofy_protocol_core.crypto.exceptions.CryptoIdentityNotFound;
import com.masl.goofy_protocol_core.crypto.isolated.BaseCryptoTestBase;
import com.masl.goofy_protocol_core.crypto.isolated.asymm.AsymmCrypto;
import com.masl.goofy_protocol_core.crypto.isolated.asymm.AsymmCryptoType;
import com.masl.goofy_protocol_core.crypto.isolated.asymm.GlobAsymmCrypto;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.mockito.Mockito;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Map;
import java.util.stream.Stream;

import static com.masl.goofy_protocol_core.crypto.connected.GenericHandleCrypto.DEF_DOMAIN_SEPARATOR;
import static org.assertj.core.api.Assertions.assertThat;

@Tag("crypto")
@Execution(ExecutionMode.CONCURRENT)
class CryptoIdentityTests extends BaseCryptoTestBase {
	private static final String DEF_DOMAIN = "rocc.systems";
	private static final String DEF_METHOD = "GET";
	private static final String DEF_PATH = "/api/test";
	private static final byte[] DEF_BODY = "abcde12345".repeat(100000).getBytes(StandardCharsets.UTF_8);

	private final GlobAsymmCrypto crypto = new GlobAsymmCrypto();
	private final SignedRequestValidator basicValidator = new BasicRequestValidator();

	private HandleCrypto handleCrypto;

	@BeforeEach
	void preTest() {
		handleCrypto = new HandleCrypto(new IsolatedHandleHelper());
	}


	// Helper Method to get all Types and Sizes
	static Stream<Arguments> twoCryptoTypes() {
		return Stream.of(AsymmCryptoType.values())
				.flatMap(type1 -> Arrays.stream(AsymmCryptoType.values())
						.map(type2 -> Arguments.of(type1, type2)));
	}

	// Create Identity -> Verify provided Revocation Certificate (+ Check Serialize of Deserialize of Identity and Revocation Certificate)
	@ParameterizedTest(name = "Create Identity & Check Revocation Cert (type={0})")
	@EnumSource(AsymmCryptoType.class)
	void testIdentityAndRevocationCert(AsymmCryptoType type) {
		var identityRev = crypto.generateCryptoIdentity(type, handleCrypto);
		assertThat(identityRev).isNotNull();
		assertThat(identityRev.identity()).isNotNull();
		assertThat(identityRev.GENERATED_REVOCATION_CERT()).isNotNull();

		var identity = identityRev.identity();
		assertThat(identity.toPublicIdentity().strippedHandle()).isNotNull();
		assertThat(identity.isIdentityValid(handleCrypto));

		var revCert = identityRev.GENERATED_REVOCATION_CERT();
		assertThat(crypto.checkRevocationCert(identity.getNewestPubKey().serialize(), revCert.serialize())).isTrue();

		assertThat(identity.serialize())
				.isEqualTo(CryptoIdentity.PrivateCryptoIdentity.parse(identity.serialize()).serialize());

		assertThat(identity.toPublicIdentity().serialize())
				.isEqualTo(CryptoIdentity.PublicCryptoIdentity.parse(identity.toPublicIdentity().serialize()).serialize());

		assertThat(revCert.serialize())
			.isEqualTo(AsymmCrypto.RevocationCertificate.parse(revCert.serialize()).serialize());
	}


	// Create Identity -> Generate Migration Certificate, Verify Cert (+ Check Serialize of Deserialize)
	@ParameterizedTest(name = "Create Identities & Check Migration Cert (type={0}, type2={1})")
	@MethodSource("twoCryptoTypes")
	void testIdentityAndMigrationCert(AsymmCryptoType type1, AsymmCryptoType type2) {
		var identityRev = crypto.generateCryptoIdentity(type1, handleCrypto);
		var identity = identityRev.identity();
		assertThat(identity.isIdentityValid(handleCrypto));

		var newKeypair = crypto.generateKeypair(type2);
		assertThat(newKeypair).isNotNull();

		var migrationCert = crypto.generateKeypairMigrationCert(identity.getNewestPrivKey().serialize(), newKeypair.pub().serialize());
		assertThat(migrationCert).isNotNull();

		assertThat(migrationCert.serialize())
				.isEqualTo(CryptoIdentity.KeypairMigrationCertificate.parse(migrationCert.serialize()).serialize());

		assertThat(crypto.checkKeypairMigrationCert(identity.getNewestPubKey().serialize(), newKeypair.pub().serialize(), migrationCert.serialize())).isTrue();
	}

	// Attach Revocation Cert to Identity, Verify
	@ParameterizedTest(name = "Create Identities & Check Revocation (type={0})")
	@EnumSource(AsymmCryptoType.class)
	void testIdentityRevocation(AsymmCryptoType type) {
		var identityRev1 = crypto.generateCryptoIdentity(type, handleCrypto);
		var revCert1 = identityRev1.GENERATED_REVOCATION_CERT();
		var identity1 = identityRev1.identity();
		assertThat(identity1.isIdentityValid(handleCrypto)).isTrue();
		assertThat(identity1.isIdentityUsable()).isTrue();

		var newIdentity = identity1.withCompleteRevocation(revCert1);
		assertThat(newIdentity.isIdentityValid(handleCrypto)).isTrue();
		assertThat(newIdentity.isIdentityUsable()).isFalse();
	}

	// Attach Migration & Revocation Cert to Identity, Verify
	@ParameterizedTest(name = "Create Identities & Check Migration (type1={0}, type2={1})")
	@MethodSource("twoCryptoTypes")
	void testIdentityMigration(AsymmCryptoType type1, AsymmCryptoType type2) {
		var identityRev1 = crypto.generateCryptoIdentity(type1, handleCrypto);
		var revCert1 = identityRev1.GENERATED_REVOCATION_CERT();
		var identity1 = identityRev1.identity();
		assertThat(identity1.isIdentityValid(handleCrypto));

		var newKeypair = crypto.generateKeypair(type2);
		assertThat(newKeypair).isNotNull();

		var newIdentityRev = identity1.withMigration(newKeypair, revCert1);
		var newIdentity = newIdentityRev.identity();
		assertThat(newIdentity.isIdentityValid(handleCrypto)).isTrue();
		assertThat(newIdentity.isIdentityUsable()).isTrue();
	}

	// Create Identity, Attach Revocation, Send Request (Should FAIL)
	@ParameterizedTest(name = "Create Identity & Check Revocation in Request (type={0})")
	@EnumSource(AsymmCryptoType.class)
	void testIdentityRevocationRequest(AsymmCryptoType type) throws CryptoIdentityNotFound {
		var identityRev1 = crypto.generateCryptoIdentity(type, handleCrypto);
		var revCert1 = identityRev1.GENERATED_REVOCATION_CERT();
		var identity1 = identityRev1.identity();
		assertThat(identity1.isIdentityValid(handleCrypto)).isTrue();
		assertThat(identity1.isIdentityUsable()).isTrue();

		var newIdentity = identity1.withCompleteRevocation(revCert1);
		assertThat(newIdentity.isIdentityValid(handleCrypto)).isTrue();
		assertThat(newIdentity.isIdentityUsable()).isFalse();

		// Create fresh & mocked HandleCrypto
		GenericHandleCrypto freshHandleCrypto = Mockito.mock(GenericHandleCrypto.class);
		Mockito.when(freshHandleCrypto.getCryptoIdentityFromHandle(newIdentity.strippedHandle() + DEF_DOMAIN_SEPARATOR + DEF_DOMAIN))
				.thenReturn(CryptoIdentity.PrivateCryptoIdentity.parse(newIdentity.serialize()).toPublicIdentity()); // Very verbose but i want it to be fully separated

		// Try to Sign with new identity (Should fail)
		SignedRequest temp = SignedRequest.fromParts(newIdentity, DEF_METHOD, DEF_PATH, DEF_BODY, handleCrypto);
		assertThat(temp.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.UNUSABLE_CRYPTO_IDENTITY);

		// Sign with old identity
		SignedRequest req = SignedRequest.fromParts(identity1, DEF_METHOD, DEF_PATH, DEF_BODY, handleCrypto);
		assertThat(req.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.VALID);

		// Turn into Headers & Check
		Map<String, String> headers1 = req.toHeadersWithCryptoIdentity();
		Map<String, String> headers2 = req.toHeadersWithHandle(DEF_DOMAIN);
		assertThat(SignedRequest.hasAllRequestHeaders(headers1)).isTrue();
		assertThat(SignedRequest.hasAllRequestHeaders(headers2)).isTrue();

		// Reconstruct from Headers (Using normal HandleCrypto) -> Should be valid because the server doesn't know yet
		SignedRequest reconstructed1 = SignedRequest.fromRequestHeaders(headers1, DEF_METHOD, DEF_PATH, DEF_BODY, handleCrypto);
		assertThat(reconstructed1.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.VALID);

		// Reconstruct from Headers (Using Fresh HandleCrypto with mocked lookup) -> should fail because the server should look the identity up
		SignedRequest reconstructed2 = SignedRequest.fromRequestHeaders(headers2, DEF_METHOD, DEF_PATH, DEF_BODY, freshHandleCrypto);
		assertThat(reconstructed2.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.UNUSABLE_CRYPTO_IDENTITY);
	}



	// Create Identity, Migrate, Send Request with old keypair (Should FAIL)
	@ParameterizedTest(name = "Create Identity & Check Migration in Request (type1={0}, type2={1})")
	@MethodSource("twoCryptoTypes")
	void testIdentityMigrationRequest(AsymmCryptoType type1, AsymmCryptoType type2) throws CryptoIdentityNotFound {
		var initialIdentityRev = crypto.generateCryptoIdentity(type1, handleCrypto);
		var oldIdentity = initialIdentityRev.identity();
		var oldRevCert = initialIdentityRev.GENERATED_REVOCATION_CERT();

		var newKeypair = crypto.generateKeypair(type2);
		var migratedIdentityRev = oldIdentity.withMigration(newKeypair, oldRevCert);
		var migratedIdentity = migratedIdentityRev.identity();

		// The request is signed with the old identity, but the lookup now returns the migrated identity.
		GenericHandleCrypto freshHandleCrypto = Mockito.mock(GenericHandleCrypto.class);
		Mockito.when(freshHandleCrypto.getCryptoIdentityFromHandle(migratedIdentity.strippedHandle() + DEF_DOMAIN_SEPARATOR + DEF_DOMAIN))
				.thenReturn(CryptoIdentity.PrivateCryptoIdentity.parse(migratedIdentity.serialize()).toPublicIdentity()); // Very verbose but i want it to be fully separated

		// Create Requests
		SignedRequest oldKeyRequest = SignedRequest.fromParts(oldIdentity, DEF_METHOD, DEF_PATH, DEF_BODY, handleCrypto);
		assertThat(oldKeyRequest.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.VALID);

		SignedRequest newRequest = SignedRequest.fromParts(migratedIdentity, DEF_METHOD, DEF_PATH, DEF_BODY, handleCrypto);
		assertThat(newRequest.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.VALID);

		// Turn into Headers & Check
		Map<String, String> headers1 = oldKeyRequest.toHeadersWithHandle(DEF_DOMAIN);
		Map<String, String> headers2 = newRequest.toHeadersWithHandle(DEF_DOMAIN);
		assertThat(SignedRequest.hasAllRequestHeaders(headers1)).isTrue();
		assertThat(SignedRequest.hasAllRequestHeaders(headers2)).isTrue();

		// Reconstruct Old Request from Headers -> Should fail
		SignedRequest reconstructed1 = SignedRequest.fromRequestHeaders(headers1, DEF_METHOD, DEF_PATH, DEF_BODY, freshHandleCrypto);
		assertThat(reconstructed1.isValid(handleCrypto, basicValidator)).isNotEqualTo(SignedRequest.SignedRequestValidity.VALID);

		// Reconstruct Old Request from Headers -> Should succeed
		SignedRequest reconstructed2 = SignedRequest.fromRequestHeaders(headers2, DEF_METHOD, DEF_PATH, DEF_BODY, freshHandleCrypto);
		assertThat(reconstructed2.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.VALID);
	}

	// Create Identity, Make 10x Migrations, Verify and Verify Request
	@ParameterizedTest(name = "Create Identity & Check 10 Migrations (type={0})")
	@EnumSource(AsymmCryptoType.class)
	void testIdentityTenMigrations(AsymmCryptoType type) {
		var identityRev = crypto.generateCryptoIdentity(type, handleCrypto);
		var identity = identityRev.identity();
		assertThat(identity.isIdentityValid(handleCrypto)).isTrue();
		assertThat(identity.isIdentityUsable()).isTrue();

		for (int i = 0; i < 9; i++) {
			var newKeypair = crypto.generateKeypair(type);
			assertThat(newKeypair).isNotNull();

			identityRev = identity.withMigration(newKeypair, identityRev.GENERATED_REVOCATION_CERT());
			identity = identityRev.identity();
		}

		assertThat(identity.getAllKeypairInfos().size()).isEqualTo(10);
		assertThat(identity.isIdentityValid(handleCrypto)).isTrue();
		assertThat(identity.isIdentityUsable()).isTrue();

		SignedRequest request = SignedRequest.fromParts(identity, DEF_METHOD, DEF_PATH, DEF_BODY, handleCrypto);
		assertThat(request.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.VALID);
	}


	// Create Identity, Make 100x Migrations, verify and verify request (Should FAIL)
	@Test
	void testIdentity100Migrations() {
		var identityRev = crypto.generateCryptoIdentity(GlobAsymmCrypto.DEFAULT_TYPE, handleCrypto);
		var identity = identityRev.identity();
		assertThat(identity.isIdentityValid(handleCrypto)).isTrue();
		assertThat(identity.isIdentityUsable()).isTrue();

		for (int i = 0; i < 99; i++) {
			var newKeypair = crypto.generateKeypair(GlobAsymmCrypto.DEFAULT_TYPE);
			assertThat(newKeypair).isNotNull();

			identityRev = identity.withMigration(newKeypair, identityRev.GENERATED_REVOCATION_CERT());
			identity = identityRev.identity();
		}

		assertThat(identity.getAllKeypairInfos().size()).isEqualTo(100);
		assertThat(identity.isIdentityValid(handleCrypto)).isTrue();
		assertThat(identity.isIdentityUsable()).isTrue();

		SignedRequest request = SignedRequest.fromParts(identity, DEF_METHOD, DEF_PATH, DEF_BODY, handleCrypto);
		assertThat(request.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.VALID);

		// 101 should fail
		{
			var newKeypair = crypto.generateKeypair(GlobAsymmCrypto.DEFAULT_TYPE);
			assertThat(newKeypair).isNotNull();

			identityRev = identity.withMigration(newKeypair, identityRev.GENERATED_REVOCATION_CERT());
			identity = identityRev.identity();

			assertThat(identity.getAllKeypairInfos().size()).isEqualTo(101);
			assertThat(identity.isIdentityValid(handleCrypto)).isFalse();
		}
	}

	// TODO: Test with Manipulate Handle

	// TODO: Test with Manipulate Public Key / Signatures
}
