#include <openssl/bio.h>
#include <openssl/evp.h>
#include <openssl/pem.h>

#include "dhe.h"

/**
 * Open file <filename>, read public Diffie-Hellman parameters P and G and store them in <pdhm>
 * @param pdhm Diffie-Hellman key exchange context
 * @param filename file from which to read P and G
 */
EVP_PKEY *__read_pg_from_file(const char *filename) {
	/* Get DH modulus and generator (P and G) */
	BIO *pbio = BIO_new_file(filename, "r");
	CHECK(pbio != NULL, "BIO_new_file");

	/* Read P and G from f */
	EVP_PKEY *params = PEM_read_bio_Parameters(pbio, NULL);
	CHECK(params != NULL, "PEM_read_bio_Parameters");

	BIO_free(pbio);
	return params;
}
