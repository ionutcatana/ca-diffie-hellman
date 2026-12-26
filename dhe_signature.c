#include <openssl/evp.h>
#include <openssl/x509.h>
#include <string.h>

#include "dhe.h"

EVP_PKEY *generate_sig_keypair(void) {
	EVP_PKEY *pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-DSA-65");
	CHECK(pkey != NULL, "EVP_PKEY_Q_keygen ML-DSA-65");
	return pkey;
}

unsigned char *export_pubkey_der(EVP_PKEY *pkey, size_t *out_len) {
	int len = i2d_PUBKEY(pkey, NULL);
	CHECK(len > 0, "i2d_PUBKEY");
	unsigned char *buf = malloc((size_t)len);
	CHECK(buf != NULL, "malloc");
	unsigned char *p = buf;
	CHECK(i2d_PUBKEY(pkey, &p) == len, "i2d_PUBKEY");
	*out_len = (size_t)len;
	return buf;
}

EVP_PKEY *import_pubkey_der(const unsigned char *der, size_t len) {
	const unsigned char *p = der;
	EVP_PKEY *pkey = d2i_PUBKEY(NULL, &p, (long)len);
	CHECK(pkey != NULL, "d2i_PUBKEY");
	return pkey;
}

static unsigned char *concat_pubkeys(const unsigned char *sig_pub_der, size_t sig_pub_len,
				     const unsigned char *dh_pub, size_t dh_pub_len,
				     size_t *out_len) {
	*out_len = sig_pub_len + dh_pub_len;
	unsigned char *msg = malloc(*out_len);
	CHECK(msg != NULL, "malloc");
	memcpy(msg, sig_pub_der, sig_pub_len);
	memcpy(msg + sig_pub_len, dh_pub, dh_pub_len);
	return msg;
}

void sign_pubkeys(EVP_PKEY *sig_pkey, const unsigned char *sig_pub_der, size_t sig_pub_len,
		  const unsigned char *dh_pub, size_t dh_pub_len, unsigned char **sig, size_t *sig_len) {
	size_t msg_len = 0;
	unsigned char *msg = concat_pubkeys(sig_pub_der, sig_pub_len, dh_pub, dh_pub_len, &msg_len);

	EVP_MD_CTX *sign_ctx = EVP_MD_CTX_new();
	CHECK(sign_ctx != NULL, "EVP_MD_CTX_new");
	CHECK(EVP_DigestSignInit(sign_ctx, NULL, NULL, NULL, sig_pkey) == 1, "EVP_DigestSignInit");
	CHECK(EVP_DigestSign(sign_ctx, NULL, sig_len, msg, msg_len) == 1, "EVP_DigestSign");
	*sig = malloc(*sig_len);
	CHECK(*sig != NULL, "malloc");
	CHECK(EVP_DigestSign(sign_ctx, *sig, sig_len, msg, msg_len) == 1, "EVP_DigestSign");

	EVP_MD_CTX_free(sign_ctx);
	free(msg);
}

int verify_pubkeys(EVP_PKEY *sig_pkey, const unsigned char *sig_pub_der, size_t sig_pub_len,
		   const unsigned char *dh_pub, size_t dh_pub_len, const unsigned char *sig, size_t sig_len) {
	size_t msg_len = 0;
	unsigned char *msg = concat_pubkeys(sig_pub_der, sig_pub_len, dh_pub, dh_pub_len, &msg_len);

	EVP_MD_CTX *verify_ctx = EVP_MD_CTX_new();
	CHECK(verify_ctx != NULL, "EVP_MD_CTX_new");
	CHECK(EVP_DigestVerifyInit(verify_ctx, NULL, NULL, NULL, sig_pkey) == 1, "EVP_DigestVerifyInit");
	int rc = EVP_DigestVerify(verify_ctx, sig, sig_len, msg, msg_len);

	EVP_MD_CTX_free(verify_ctx);
	free(msg);
	return rc == 1;
}
