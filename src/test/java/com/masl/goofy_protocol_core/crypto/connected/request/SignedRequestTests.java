package com.masl.goofy_protocol_core.crypto.connected.request;

import com.masl.goofy_protocol_core.crypto.connected.CryptoIdentity;
import com.masl.goofy_protocol_core.crypto.connected.GenericHandleCrypto;
import com.masl.goofy_protocol_core.crypto.connected.HandleCrypto;
import com.masl.goofy_protocol_core.crypto.connected.IsolatedHandleHelper;
import com.masl.goofy_protocol_core.crypto.exceptions.CryptoIdentityNotFound;
import com.masl.goofy_protocol_core.crypto.isolated.BaseCryptoTestBase;
import com.masl.goofy_protocol_core.crypto.isolated.asymm.AsymmCryptoType;
import com.masl.goofy_protocol_core.crypto.isolated.asymm.GlobAsymmCrypto;
import lombok.extern.slf4j.Slf4j;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.Execution;
import org.junit.jupiter.api.parallel.ExecutionMode;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.mockito.Mockito;

import java.nio.charset.StandardCharsets;
import java.util.Map;

import static com.masl.goofy_protocol_core.crypto.connected.GenericHandleCrypto.DEF_DOMAIN_SEPARATOR;
import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.doReturn;

@Slf4j
@Tag("crypto")
@Execution(ExecutionMode.CONCURRENT)
class SignedRequestTests extends BaseCryptoTestBase {
    // Using EC_C25519 & DEF_METHOD & DEF_PATH & DEF_BODY
	private static final Map<String, String> knownHeaders = Map.of(
		"X-Goofy-Identity-Count", "1",
		"X-Goofy-Identity-0", "eyJwdWJLZXkiOiJQVUIuRUNfUDI1Ni5NRmt3RXdZSEtvWkl6ajBDQVFZSUtvWkl6ajBEQVFjRFFnQUVSUmc3Y0FWdldLUFNLNjVNajgtUWlhSm1neWd5MTQtMHV5NjlKM200UkVwUWdKT2xROXp5eXcxbnh4LVZwYXlwRmpFYm1XZ3g3VGxKeGpQLUY4ZDdxQT09LlguamVxMDdreUpBMDdGZnhoTmpEOWJoeU1UcnFwZ2NGQ2RhbDBiWE5EX3JTTT0uTUVZQ0lRRG1wbGZ5S1EzVUJ1NjNKYl9BSjZpcklZeGdsaTQycUJZM3kydGdGQ2JfNlFJaEFQczFFT0M0Zm01dEJNRHBiQXdGRllJOUFKOENNdm44aUxIR1JocVhoSTlVIn0=",
		"X-Goofy-Signature", "MEQCIHP3GFeWjHUgfPp1E1ipVjHSttsPW9l6-I1iSS4fcHwgAiApZzPV9RZ12RbQXMn5nKd3POx_b-TSXpJS3g-HTV2_Mg==",
		"X-Goofy-Valid-Until", "1798860490510",
		"X-Goofy-Id", "-3758002476349123725"
	);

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

	void checkFields(SignedRequest original, SignedRequest check) {
		assertThat(original.identity().getAllKeypairInfos().stream().map(CryptoIdentity.PublicKeypairInfo::serialize).toList())
			.isEqualTo(check.identity().getAllKeypairInfos().stream().map(CryptoIdentity.PublicKeypairInfo::serialize).toList());
		assertThat(original.identity().strippedHandle()).isEqualTo(check.identity().strippedHandle());
		assertThat(original.signature()).isEqualTo(check.signature());
		assertThat(original.uniqueId()).isEqualTo(check.uniqueId());
		assertThat(original.validUntil().toEpochMilli()).isEqualTo(check.validUntil().toEpochMilli()); // Gets rounded
		assertThat(original.method()).isEqualTo(check.method());
		assertThat(original.pathHash()).isEqualTo(check.pathHash());
		assertThat(original.bodyHash()).isEqualTo(check.bodyHash());
	}

	@ParameterizedTest(name = "Create & Verify SignedRequest (type={0}) (Crypto Identity, No Body)")
	@EnumSource(AsymmCryptoType.class)
	void testCreateAndVerifyRequestCryptoIdentityNoBody(AsymmCryptoType type) throws CryptoIdentityNotFound {
		var identityRev = crypto.generateCryptoIdentity(type, handleCrypto);
		var identity = identityRev.identity();

		// Sign
		SignedRequest req = SignedRequest.fromParts(identity, DEF_METHOD, DEF_PATH, handleCrypto);
		// Verify
		assertThat(req.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.VALID);

		// Turn into Headers
		Map<String, String> headers = req.toHeadersWithCryptoIdentity();

		// Check Headers
		assertThat(SignedRequest.hasAllRequestHeaders(headers)).isTrue();
		int headerSize = headers.entrySet().stream().reduce(0, (acc, e) -> acc + e.getKey().length() + e.getValue().length(), Integer::sum);
		log.info(" > SignedRequest Headers Size for {} & Pubkey: {} bytes", type, headerSize);

		// Reconstruct from Headers
		SignedRequest reconstructed = SignedRequest.fromRequestHeaders(headers, DEF_METHOD, DEF_PATH, handleCrypto);
		// Check fields
		checkFields(req, reconstructed);
		// Verify
		assertThat(reconstructed.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.VALID);
	}

	@ParameterizedTest(name = "Create & Verify SignedRequest (type={0}) (Crypto Identity, With Body)")
	@EnumSource(AsymmCryptoType.class)
	void testCreateAndVerifyRequestCryptoIdentityBody(AsymmCryptoType type) throws CryptoIdentityNotFound {
		var identityRev = crypto.generateCryptoIdentity(type, handleCrypto);
		var identity = identityRev.identity();

		// Sign
		SignedRequest req = SignedRequest.fromParts(identity, DEF_METHOD, DEF_PATH, DEF_BODY, handleCrypto);
		// Verify
		assertThat(req.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.VALID);

		// Turn into Headers
		Map<String, String> headers = req.toHeadersWithCryptoIdentity();

		// Check Headers
		assertThat(SignedRequest.hasAllRequestHeaders(headers)).isTrue();
		int headerSize = headers.entrySet().stream().reduce(0, (acc, e) -> acc + e.getKey().length() + e.getValue().length(), Integer::sum);
		if (headerSize < 1024)
			log.info(" > SignedRequest Headers for {}: {}", type, headers);

		// Reconstruct from Headers
		SignedRequest reconstructed = SignedRequest.fromRequestHeaders(headers, DEF_METHOD, DEF_PATH, DEF_BODY, handleCrypto);
		// Check fields
		checkFields(req, reconstructed);
		// Verify
		assertThat(reconstructed.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.VALID);
	}

	@ParameterizedTest(name = "Create & Verify SignedRequest (type={0}) (Mocked Handle -> Crypto Identity Lookup)")
	@EnumSource(AsymmCryptoType.class)
	void testCreateAndVerifyRequestHandleMockedLookup(AsymmCryptoType type) throws CryptoIdentityNotFound {
		var identityRev = crypto.generateCryptoIdentity(type, handleCrypto);
		var identity = identityRev.identity();

		// Create fresh & mocked HandleCrypto
		GenericHandleCrypto freshHandleCrypto = Mockito.mock(GenericHandleCrypto.class);
		Mockito.when(freshHandleCrypto.getCryptoIdentityFromHandle(identity.strippedHandle() + DEF_DOMAIN_SEPARATOR + DEF_DOMAIN))
			.thenReturn(CryptoIdentity.PrivateCryptoIdentity.parse(identity.serialize()).toPublicIdentity()); // Very verbose but i want it to be fully separated

		// Sign
		SignedRequest req = SignedRequest.fromParts(identity, DEF_METHOD, DEF_PATH, DEF_BODY, handleCrypto);
		// Verify
		assertThat(req.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.VALID);

		// Turn into Headers
		Map<String, String> headers = req.toHeadersWithHandle(DEF_DOMAIN);

		// Check Headers
		assertThat(SignedRequest.hasAllRequestHeaders(headers)).isTrue();
		int headerSize = headers.entrySet().stream().reduce(0, (acc, e) -> acc + e.getKey().length() + e.getValue().length(), Integer::sum);
		log.info(" > SignedRequest Headers Size for {} & Handle Lookup: {} bytes", type, headerSize);

		// Reconstruct from Headers (Using Fresh HandleCrypto with mocked lookup)
		SignedRequest reconstructed = SignedRequest.fromRequestHeaders(headers, DEF_METHOD, DEF_PATH, DEF_BODY, freshHandleCrypto);
		// Check fields
		checkFields(req, reconstructed);
		// Verify
		assertThat(reconstructed.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.VALID);
	}

	@Test
	void testKnownSignedRequestShouldHaveInvalidTime() throws CryptoIdentityNotFound {
		// Reconstruct from Headers (Using Fresh HandleCrypto -> Should not Fail)
		SignedRequest reconstructed = SignedRequest.fromRequestHeaders(knownHeaders, DEF_METHOD, DEF_PATH, DEF_BODY, handleCrypto);

		// Check Headers
		assertThat(SignedRequest.hasAllRequestHeaders(knownHeaders)).isTrue();
		// int headerSize = knownHeaders.entrySet().stream().reduce(0, (acc, e) -> acc + e.getKey().length() + e.getValue().length(), Integer::sum);

		// Verify
		assertThat(reconstructed.isValid(handleCrypto, basicValidator)).isEqualTo(SignedRequest.SignedRequestValidity.INVALID_TIME);
	}

	@Test
	void testKnownSignedRequestMockedTimeShouldBeValid() throws CryptoIdentityNotFound {
		// Create spy BasicRequestValidator with one mocked response
		BasicRequestValidator validator = Mockito.spy(BasicRequestValidator.class);
		doReturn(true).when(validator).isValidUntilValid(Mockito.any());

		// Reconstruct from Headers (Using Fresh HandleCrypto -> Should not Fail)
		SignedRequest reconstructed = SignedRequest.fromRequestHeaders(knownHeaders, DEF_METHOD, DEF_PATH, DEF_BODY, handleCrypto);

		// Check Headers
		assertThat(SignedRequest.hasAllRequestHeaders(knownHeaders)).isTrue();
		// int headerSize = knownHeaders.entrySet().stream().reduce(0, (acc, e) -> acc + e.getKey().length() + e.getValue().length(), Integer::sum);

		// Verify
		assertThat(reconstructed.isValid(handleCrypto, validator)).isEqualTo(SignedRequest.SignedRequestValidity.VALID);
	}
}
