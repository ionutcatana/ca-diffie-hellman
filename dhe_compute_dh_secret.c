#include <openssl/evp.h>

#include "dhe.h"

int compute_dh_secret(EVP_PKEY *dh_params, EVP_PKEY *dh_pkey, const unsigned char *buf_pubkey_theirs,
		      unsigned char *buf_secret_key, size_t secret_buf_len) {
	// TODO 3:get the public key into the BIGNUM buffer pub_key_theirs (what might correspond to BN_bn2bin ?)
	EVP_PKEY *peer_pkey = EVP_PKEY_new();
	CHECK(peer_pkey != NULL, "EVP_PKEY_new");
	CHECK(EVP_PKEY_copy_parameters(peer_pkey, dh_params) == 1, "EVP_PKEY_copy_parameters");
	CHECK(EVP_PKEY_set1_encoded_public_key(peer_pkey, buf_pubkey_theirs, PUB_KEY_LEN) == 1, "EVP_PKEY_set1_encoded_public_key");

	// TODO 4: compute the secret key from our DH structure and the other party public key
	// return the length in the integer n, although we expect it to be PUB_KEY_LEN
	EVP_PKEY_CTX *derive_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, dh_pkey, NULL);
	CHECK(derive_ctx != NULL, "EVP_PKEY_CTX_new_from_pkey");
	CHECK(EVP_PKEY_derive_init(derive_ctx) == 1, "EVP_PKEY_derive_init");
	CHECK(EVP_PKEY_derive_set_peer(derive_ctx, peer_pkey) == 1, "EVP_PKEY_derive_set_peer");
	size_t secret_len = secret_buf_len;
	CHECK(EVP_PKEY_derive(derive_ctx, buf_secret_key, &secret_len) == 1, "EVP_PKEY_derive");
	EVP_PKEY_CTX_free(derive_ctx);
	EVP_PKEY_free(peer_pkey);

	return (int)secret_len;
}
