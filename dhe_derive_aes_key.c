#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <string.h>

#include "dhe.h"

void derive_aes_key(const unsigned char *dh_secret, size_t dh_len, const unsigned char *kem_secret,
		    size_t kem_len, unsigned char *key) {
	size_t ikm_len = dh_len + kem_len;
	unsigned char *ikm = malloc(ikm_len);
	CHECK(ikm != NULL, "malloc");
	memcpy(ikm, dh_secret, dh_len);
	if (kem_secret != NULL && kem_len > 0) {
		memcpy(ikm + dh_len, kem_secret, kem_len);
	}

	EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
	CHECK(kdf != NULL, "EVP_KDF_fetch");
	EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
	CHECK(kctx != NULL, "EVP_KDF_CTX_new");
	EVP_KDF_free(kdf);

	static const unsigned char info[] = "lab6c-tofu-aes-256-cbc";
	OSSL_PARAM params[4];
	params[0] = OSSL_PARAM_construct_utf8_string(OSSL_KDF_PARAM_DIGEST, "SHA256", 0);
	params[1] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_KEY, ikm, ikm_len);
	params[2] = OSSL_PARAM_construct_octet_string(OSSL_KDF_PARAM_INFO, (void *)info, sizeof(info) - 1);
	params[3] = OSSL_PARAM_construct_end();

	CHECK(EVP_KDF_derive(kctx, key, 32, params) == 1, "EVP_KDF_derive");

	EVP_KDF_CTX_free(kctx);
	free(ikm);
}
