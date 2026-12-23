#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>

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

void my_receive(int sockfd, unsigned char *buffer, int length) {
	int bytes_received = 0;
	while (bytes_received < length) {
		int rc = recv(sockfd, buffer + bytes_received, length - bytes_received, 0);
		CHECK(rc >= 0, "recv");

		bytes_received += rc;
	}
}

void send_all(int sockfd, const unsigned char *buffer, size_t length) {
	size_t bytes_sent = 0;
	while (bytes_sent < length) {
		ssize_t rc = send(sockfd, buffer + bytes_sent, length - bytes_sent, 0);
		CHECK(rc >= 0, "send");

		bytes_sent += rc;
	}
}

int main(int argc, char *argv[]) {
	unsigned int serv_port = 1337;
	char *serv_ip = "127.0.0.1";
	char *filename = "smallfile.dat";

	// get arg params
	int opt = 0;
	while ((opt = getopt(argc, argv, "i:p:f:")) != -1) {
		switch (opt) {
		case 'i':
			serv_ip = optarg;
			break;
		case 'p':
			serv_port = atoi(optarg);
			break;
		case 'f':
			filename = optarg;
			break;
		default:
			fprintf(stderr, "Usage %s [-i IP] [-p PORT] [-f FILENAME]\n", argv[0]);
			exit(EXIT_FAILURE);
		}
	}

	// get DH public key using fixed parameters
	EVP_PKEY *dh_params = __read_pg_from_file("dhparam.pem");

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

	// Export public key to binary and print it
	int n = BN_num_bytes(pub_key);
	printf("[server] Pub key has %d bytes\n", n);
	CHECK(PUB_KEY_LEN == n, "DH PUB KEY LEN");
	unsigned char buf_pubkey_ours[256];
	BN_bn2bin(pub_key, buf_pubkey_ours);
	BN_free(pub_key);
	printf("[server] Our public key is: ");
	for(int k=0; k<n; k++) {
		printf("%02X", buf_pubkey_ours[k]);
	}
	printf("\n");

	/* Create new socket */
	int listen_fd = socket(AF_INET, SOCK_STREAM, 0);
	CHECK(listen_fd >= 0, "socket");

	/* Setup sockaddr_in struct */
	struct sockaddr_in server_addr;
	server_addr.sin_family = AF_INET;
	server_addr.sin_addr.s_addr = inet_addr(serv_ip);
	server_addr.sin_port = htons(serv_port);

	/* Bind */
	CHECK(bind(listen_fd, (struct sockaddr *) &server_addr, sizeof(server_addr)) >= 0, "bind");

	/* Listen */
	CHECK(listen(listen_fd, 0) >= 0, "listen");

	printf("[server] Server listening on port %d...\n", serv_port);

	/* Accept incoming connections */
	while(1) {
		struct sockaddr_in client_addr;
		socklen_t client_len = sizeof(client_addr);
		int connect_fd = accept(listen_fd, (struct sockaddr *) &client_addr, &client_len);
		CHECK(connect_fd >= 0, "accept");

		printf("[server] Got a request...\n");

		printf("[server] Sending public key...\n");
		int len = send(connect_fd, buf_pubkey_ours, n, 0);
		CHECK(len >= 0, "send");

		unsigned char buf_pubkey_theirs[256];
		my_receive(connect_fd, buf_pubkey_theirs, 256);
		printf("[server] Received public key from client...\n");
		printf("[server] The received public key is: ");
		for(int k=0; k<PUB_KEY_LEN; k++) {
			printf("%02X", buf_pubkey_theirs[k]);
		}
		printf("\n");

		// Obtain the secret key

		// TODO 3:get the public key into the BIGNUM buffer pub_key_theirs (what might correspond to BN_bn2bin ?)
		EVP_PKEY *peer_pkey = EVP_PKEY_new();
		CHECK(peer_pkey != NULL, "EVP_PKEY_new");
		CHECK(EVP_PKEY_copy_parameters(peer_pkey, dh_params) == 1, "EVP_PKEY_copy_parameters");
		CHECK(EVP_PKEY_set1_encoded_public_key(peer_pkey, buf_pubkey_theirs, PUB_KEY_LEN) == 1, "EVP_PKEY_set1_encoded_public_key");

		// TODO 4: compute the secret key from our DH structure and the other party public key
		// return the length in the integer n, although we expect it to be PUB_KEY_LEN
		unsigned char buf_secret_key[256];
		EVP_PKEY_CTX *derive_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, dh_pkey, NULL);
		CHECK(derive_ctx != NULL, "EVP_PKEY_CTX_new_from_pkey");
		CHECK(EVP_PKEY_derive_init(derive_ctx) == 1, "EVP_PKEY_derive_init");
		CHECK(EVP_PKEY_derive_set_peer(derive_ctx, peer_pkey) == 1, "EVP_PKEY_derive_set_peer");
		size_t secret_len = sizeof(buf_secret_key);
		CHECK(EVP_PKEY_derive(derive_ctx, buf_secret_key, &secret_len) == 1, "EVP_PKEY_derive");
		n = (int)secret_len;
		EVP_PKEY_CTX_free(derive_ctx);
		EVP_PKEY_free(peer_pkey);

		// Print exchanged secret key
		printf("[client] Exchanged secret key has %d bytes\n", n);
		printf("[client] The exchanged secret key is: ");
		for(int k=0; k<n; k++) {
			printf("%02X", buf_secret_key[k]);
		}
		printf("\n");

		// Post-quantum ML-KEM-768 key exchange
		uint32_t net_kem_pub_len = 0;
		my_receive(connect_fd, (unsigned char *)&net_kem_pub_len, sizeof(net_kem_pub_len));
		size_t kem_pub_len = ntohl(net_kem_pub_len);
		CHECK(kem_pub_len > 0 && kem_pub_len <= 4096, "kem_pub_len");
		unsigned char *kem_pub = malloc(kem_pub_len);
		CHECK(kem_pub != NULL, "malloc");
		my_receive(connect_fd, kem_pub, (int)kem_pub_len);

		EVP_PKEY *kem_pkey = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-768", NULL, kem_pub, kem_pub_len);
		CHECK(kem_pkey != NULL, "EVP_PKEY_new_raw_public_key_ex");
		free(kem_pub);

		EVP_PKEY_CTX *kem_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, kem_pkey, NULL);
		CHECK(kem_ctx != NULL, "EVP_PKEY_CTX_new_from_pkey");
		CHECK(EVP_PKEY_encapsulate_init(kem_ctx, NULL) == 1, "EVP_PKEY_encapsulate_init");

		size_t kem_ct_len = 0, kem_secret_len = 0;
		CHECK(EVP_PKEY_encapsulate(kem_ctx, NULL, &kem_ct_len, NULL, &kem_secret_len) == 1, "EVP_PKEY_encapsulate");
		unsigned char *kem_ct = malloc(kem_ct_len);
		unsigned char *kem_secret = malloc(kem_secret_len);
		CHECK(kem_ct != NULL && kem_secret != NULL, "malloc");
		CHECK(EVP_PKEY_encapsulate(kem_ctx, kem_ct, &kem_ct_len, kem_secret, &kem_secret_len) == 1, "EVP_PKEY_encapsulate");

		uint32_t net_kem_ct_len = htonl((uint32_t)kem_ct_len);
		send_all(connect_fd, (const unsigned char *)&net_kem_ct_len, sizeof(net_kem_ct_len));
		send_all(connect_fd, kem_ct, kem_ct_len);

		printf("[server] ML-KEM-768 shared secret has %zu bytes\n", kem_secret_len);
		printf("[server] The ML-KEM-768 shared secret is: ");
		for (size_t k = 0; k < kem_secret_len; k++) {
			printf("%02X", kem_secret[k]);
		}
		printf("\n");

		// Derive AES-256 key from SHA-256(DH secret || ML-KEM-768 secret), send random IV, and send encrypted file
		unsigned char key[EVP_MAX_MD_SIZE];
		unsigned int key_len = 0;
		EVP_MD_CTX *md_ctx = EVP_MD_CTX_new();
		CHECK(md_ctx != NULL, "EVP_MD_CTX_new");
		CHECK(EVP_DigestInit_ex(md_ctx, EVP_sha256(), NULL) == 1, "EVP_DigestInit_ex");
		CHECK(EVP_DigestUpdate(md_ctx, buf_secret_key, (size_t)n) == 1, "EVP_DigestUpdate");
		CHECK(EVP_DigestUpdate(md_ctx, kem_secret, kem_secret_len) == 1, "EVP_DigestUpdate");
		CHECK(EVP_DigestFinal_ex(md_ctx, key, &key_len) == 1, "EVP_DigestFinal_ex");
		EVP_MD_CTX_free(md_ctx);

		free(kem_secret);
		free(kem_ct);
		EVP_PKEY_CTX_free(kem_ctx);
		EVP_PKEY_free(kem_pkey);

		unsigned char iv[16];
		CHECK(RAND_bytes(iv, sizeof(iv)) == 1, "RAND_bytes");
		send_all(connect_fd, iv, sizeof(iv));

		int file_fd = open(filename, O_RDONLY);
		CHECK(file_fd >= 0, "open");

		EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
		CHECK(ctx != NULL, "EVP_CIPHER_CTX_new");
		CHECK(EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) == 1, "EVP_EncryptInit_ex");

		unsigned char buf[MAXSIZE];
		unsigned char outbuf[MAXSIZE + EVP_MAX_BLOCK_LENGTH];
		int outlen = 0;
		size_t bytes_sent = 0;
		ssize_t bytes_read;
		while ((bytes_read = read(file_fd, buf, sizeof(buf))) > 0) {
			CHECK(EVP_EncryptUpdate(ctx, outbuf, &outlen, buf, (int)bytes_read) == 1, "EVP_EncryptUpdate");
			send_all(connect_fd, outbuf, (size_t)outlen);
			bytes_sent += (size_t)bytes_read;
		}
		CHECK(bytes_read >= 0, "read");

		CHECK(EVP_EncryptFinal_ex(ctx, outbuf, &outlen) == 1, "EVP_EncryptFinal_ex");
		send_all(connect_fd, outbuf, (size_t)outlen);

		printf("[server] Encrypted and sent %zu bytes from %s\n", bytes_sent, filename);

		EVP_CIPHER_CTX_free(ctx);
		close(file_fd);
		close(connect_fd);
	}

	close(listen_fd);

	EVP_PKEY_free(dh_pkey);
	EVP_PKEY_free(dh_params);
	return 0;
}
