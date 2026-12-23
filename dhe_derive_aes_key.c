#include <openssl/evp.h>

#include "dhe.h"

void derive_aes_key(const unsigned char *dh_secret, size_t dh_len, const unsigned char *kem_secret,
		    size_t kem_len, unsigned char *key) {
	unsigned int key_len = 0;
	EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();
	CHECK(md_ctx != NULL, "EVP_MD_CTX_new");
	CHECK(EVP_DigestInit_ex(md_ctx, EVP_sha256(), NULL) == 1, "EVP_DigestInit_ex");
	CHECK(EVP_DigestUpdate(md_ctx, dh_secret, dh_len) == 1, "EVP_DigestUpdate");
	CHECK(EVP_DigestUpdate(md_ctx, kem_secret, kem_len) == 1, "EVP_DigestUpdate");
	CHECK(EVP_DigestFinal_ex(md_ctx, key, &key_len) == 1, "EVP_DigestFinal_ex");
	EVP_MD_CTX_free(md_ctx);
}
