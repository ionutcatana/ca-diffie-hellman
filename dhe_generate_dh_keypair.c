#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>

#include "dhe.h"

EVP_PKEY *generate_dh_keypair(EVP_PKEY *dh_params, unsigned char *buf_pubkey_ours, int *pub_len, const char *tag) {
	// TODO 1: obtain DH public key from the parameters already saved in tdh
	// Check the function DH_generate_key
	// See documentation at:
	// https://www.openssl.org/docs/man1.1.0/crypto/
	EVP_PKEY_CTX *dh_kctx = EVP_PKEY_CTX_new_from_pkey(NULL, dh_params, NULL);
	CHECK(dh_kctx != NULL, "EVP_PKEY_CTX_new_from_pkey");
	CHECK(EVP_PKEY_keygen_init(dh_kctx) == 1, "EVP_PKEY_keygen_init");
	EVP_PKEY *dh_pkey = NULL;
	CHECK(EVP_PKEY_keygen(dh_kctx, &dh_pkey) == 1, "EVP_PKEY_keygen");
	EVP_PKEY_CTX_free(dh_kctx);

	// TODO 2: obtain the public and private keys in the BIGNUM structs
	// pub_key and priv_key. Check what methods (DH_get..) may help you do that
	BIGNUM *pub_key = NULL;
	CHECK(EVP_PKEY_get_bn_param(dh_pkey, OSSL_PKEY_PARAM_PUB_KEY, &pub_key) == 1, "EVP_PKEY_get_bn_param");

	int n = BN_num_bytes(pub_key);
	printf("%s Pub key has %d bytes\n", tag, n);
	CHECK(PUB_KEY_LEN == n, "DH PUB KEY LEN");
	BN_bn2bin(pub_key, buf_pubkey_ours);
	BN_free(pub_key);

	*pub_len = n;
	return dh_pkey;
}
