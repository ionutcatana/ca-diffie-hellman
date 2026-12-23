#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/time.h>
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

void write_all(int fd, const unsigned char *buffer, size_t length) {
	size_t bytes_written = 0;
	while (bytes_written < length) {
		ssize_t rc = write(fd, buffer + bytes_written, length - bytes_written);
		CHECK(rc >= 0, "write");

		bytes_written += rc;
	}
}

int main(int argc, char *argv[]) {
	unsigned int server_port = 1337;
	char *server_ip = "127.0.0.1";
	char *filename = "recv_file";

	// Get arguments
	int opt = 0;
	while ((opt = getopt(argc, argv, "i:p:f:")) != -1) {
		switch (opt) {
		case 'i':
			server_ip = optarg;
			break;
		case 'p':
			server_port = atoi(optarg);
			break;
		case 'f':
			filename = optarg;
			break;
		default:
			fprintf(stderr, "Usage %s [-i SERVER_IP] [-p PORT] [-f RECV_FILENAME]\n", argv[0]);
			exit(EXIT_FAILURE);
		}
	}

	// Get fixed parameters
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
	printf("[client] Pub key has %d bytes\n", n);
	CHECK(PUB_KEY_LEN == n, "DH PUB KEY LEN");
	unsigned char buf_pubkey_ours[256];
	BN_bn2bin(pub_key, buf_pubkey_ours);
	BN_free(pub_key);
	printf("[client] Our public key is: ");
	for(int k=0; k<n; k++) {
		printf("%02X", buf_pubkey_ours[k]);
	}
	printf("\n");

	/* Open a TCP socket */
	int client_sockfd = socket(AF_INET, SOCK_STREAM, 0);

	if (client_sockfd < 0) {
		perror("Error in socket()");
		exit(ERR_SOCKET);
	}

	/* Setup sockaddr_in struct */
	struct sockaddr_in server_addr;
	server_addr.sin_family = AF_INET;
	server_addr.sin_addr.s_addr = inet_addr(server_ip);
	server_addr.sin_port = htons(server_port);

	socklen_t server_len = sizeof(server_addr);

	/* Open file */
	int file_fd = open(filename, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	CHECK(file_fd >= 0, "open");
	int total = 0;

	/* Connect */
	struct timeval start, connect_done, transfer_done;
	gettimeofday(&start, NULL);
	int ret = connect (client_sockfd, (struct sockaddr *) &server_addr, server_len);
	gettimeofday(&connect_done, NULL);
	CHECK(ret >= 0, "connect");

	printf("[client] Connected to %d\n", server_port);

	// Send our public key
	printf("[client] Sending public key...\n");
	int len = send(client_sockfd, buf_pubkey_ours, n, 0);
	CHECK(len >= 0, "send");

	// Get the other party public key
	unsigned char buf_pubkey_theirs[256];
	my_receive(client_sockfd, buf_pubkey_theirs, 256);
	printf("[client] Received public key from server...\n");
	printf("[client] The received public key is: ");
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
	EVP_PKEY *kem_pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
	CHECK(kem_pkey != NULL, "EVP_PKEY_Q_keygen");

	size_t kem_pub_len = 0;
	CHECK(EVP_PKEY_get_raw_public_key(kem_pkey, NULL, &kem_pub_len) == 1, "EVP_PKEY_get_raw_public_key");
	unsigned char *kem_pub = malloc(kem_pub_len);
	CHECK(kem_pub != NULL, "malloc");
	CHECK(EVP_PKEY_get_raw_public_key(kem_pkey, kem_pub, &kem_pub_len) == 1, "EVP_PKEY_get_raw_public_key");

	uint32_t net_kem_pub_len = htonl((uint32_t)kem_pub_len);
	send_all(client_sockfd, (const unsigned char *)&net_kem_pub_len, sizeof(net_kem_pub_len));
	send_all(client_sockfd, kem_pub, kem_pub_len);
	free(kem_pub);

	uint32_t net_kem_ct_len = 0;
	my_receive(client_sockfd, (unsigned char *)&net_kem_ct_len, sizeof(net_kem_ct_len));
	size_t kem_ct_len = ntohl(net_kem_ct_len);
	CHECK(kem_ct_len > 0 && kem_ct_len <= 4096, "kem_ct_len");
	unsigned char *kem_ct = malloc(kem_ct_len);
	CHECK(kem_ct != NULL, "malloc");
	my_receive(client_sockfd, kem_ct, (int)kem_ct_len);

	EVP_PKEY_CTX *kem_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, kem_pkey, NULL);
	CHECK(kem_ctx != NULL, "EVP_PKEY_CTX_new_from_pkey");
	CHECK(EVP_PKEY_decapsulate_init(kem_ctx, NULL) == 1, "EVP_PKEY_decapsulate_init");

	size_t kem_secret_len = 0;
	CHECK(EVP_PKEY_decapsulate(kem_ctx, NULL, &kem_secret_len, kem_ct, kem_ct_len) == 1, "EVP_PKEY_decapsulate");
	unsigned char *kem_secret = malloc(kem_secret_len);
	CHECK(kem_secret != NULL, "malloc");
	CHECK(EVP_PKEY_decapsulate(kem_ctx, kem_secret, &kem_secret_len, kem_ct, kem_ct_len) == 1, "EVP_PKEY_decapsulate");

	printf("[client] ML-KEM-768 shared secret has %zu bytes\n", kem_secret_len);
	printf("[client] The ML-KEM-768 shared secret is: ");
	for (size_t k = 0; k < kem_secret_len; k++) {
		printf("%02X", kem_secret[k]);
	}
	printf("\n");

	// Derive AES-256 key from SHA-256(DH secret || ML-KEM-768 secret), receive IV, and decrypt file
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
	my_receive(client_sockfd, iv, sizeof(iv));

	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	CHECK(ctx != NULL, "EVP_CIPHER_CTX_new");
	CHECK(EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) == 1, "EVP_DecryptInit_ex");

	unsigned char buf[MAXSIZE];
	unsigned char outbuf[MAXSIZE + EVP_MAX_BLOCK_LENGTH];
	int outlen = 0;
	ssize_t bytes_read;
	while ((bytes_read = recv(client_sockfd, buf, sizeof(buf), 0)) > 0) {
		CHECK(EVP_DecryptUpdate(ctx, outbuf, &outlen, buf, (int)bytes_read) == 1, "EVP_DecryptUpdate");
		write_all(file_fd, outbuf, (size_t)outlen);
		total += outlen;
	}
	CHECK(bytes_read >= 0, "recv");

	CHECK(EVP_DecryptFinal_ex(ctx, outbuf, &outlen) == 1, "EVP_DecryptFinal_ex");
	write_all(file_fd, outbuf, (size_t)outlen);
	total += outlen;

	gettimeofday(&transfer_done, NULL);
	printf("[client] Received and decrypted %d bytes into %s\n", total, filename);

	EVP_CIPHER_CTX_free(ctx);
	close(file_fd);
	close(client_sockfd);

	EVP_PKEY_free(dh_pkey);
	EVP_PKEY_free(dh_params);
	return 0;
}
