#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/dh.h>
#include <openssl/evp.h>
#include <openssl/err.h>
#include <openssl/pem.h>
#include <openssl/rand.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <fcntl.h>
#include <unistd.h>
#include <getopt.h>

#include "dhe.h"

/**
 * Open file <filename>, read public Diffie-Hellman parameters P and G and store them in <pdhm>
 * @param pdhm Diffie-Hellman key exchange context
 * @param filename file from which to read P and G
 */
DH *__read_pg_from_file(const char *filename) {
	/* Get DH modulus and generator (P and G) */
	BIO *pbio = BIO_new_file(filename, "r");
	CHECK(pbio != NULL, "BIO_new_file");

	/* Read P and G from f */
	DH *pdh = PEM_read_bio_DHparams(pbio, NULL, NULL, NULL);
	CHECK(pdh != NULL, "PEM_read_bio_DHparams");

	BIO_free(pbio);
	return pdh;
}

void my_receive(int sockfd, unsigned char *buffer, int length) {
	int bytes_received = 0;
	while (bytes_received < length) {
		int rc = recv(sockfd, buffer + bytes_received, length - bytes_received, 0);
		CHECK(rc >= 0, "recv");

		bytes_received += rc;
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
		// case 'f':
		// 	filename = optarg;
		// 	break;
		default:
			fprintf(stderr, "Usage %s [-i SERVER_IP] [-p PORT] [-f RECV_FILENAME]\n", argv[0]);
			exit(EXIT_FAILURE);
		}
	}

	// Get fixed parameters
	DH *tdh = __read_pg_from_file("dhparam.pem");

	// TODO 1: obtain DH public key from the parameters already saved in tdh
	// Check the function DH_generate_key
	// See documentation at:
	// https://www.openssl.org/docs/man1.1.0/crypto/
	CHECK(DH_generate_key(tdh) == 1, "DH_generate_key");

	// TODO 2: obtain the public and private keys in the BIGNUM structs
	// pub_key and priv_key. Check what methods (DH_get..) may help you do that
	const BIGNUM *pub_key, *priv_key;
	DH_get0_key(tdh, &pub_key, &priv_key);

	// Export public key to binary and print it
	int n = BN_num_bytes(pub_key);
	printf("[client] Pub key has %d bytes\n", n);
	CHECK(PUB_KEY_LEN == n, "DH PUB KEY LEN");
	unsigned char buf_pubkey_ours[256];
	BN_bn2bin(pub_key, buf_pubkey_ours);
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
	// int file_size;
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
	BIGNUM *pub_key_theirs = BN_bin2bn(buf_pubkey_theirs, PUB_KEY_LEN, NULL);
	CHECK(pub_key_theirs != NULL, "BN_bin2bn");

	// TODO 4: compute the secret key from our DH structure and the other party public key
	// return the length in the integer n, although we expect it to be PUB_KEY_LEN
	unsigned char buf_secret_key[256];
	n = DH_compute_key(buf_secret_key, pub_key_theirs, tdh);
	CHECK(n >= 0, "DH_compute_key");

	// Print exchanged secret key
	printf("[client] Exchanged secret key has %d bytes\n", n);
	printf("[client] The exchanged secret key is: ");
	for(int k=0; k<n; k++) {
		printf("%02X", buf_secret_key[k]);
	}
	printf("\n");

	// Derive AES-256 key from DH secret, receive IV, and decrypt incoming file
	unsigned char key[EVP_MAX_MD_SIZE];
	unsigned int key_len = 0;
	CHECK(EVP_Digest(buf_secret_key, (size_t)n, key, &key_len, EVP_sha256(), NULL) == 1, "EVP_Digest");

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

	BN_free(pub_key_theirs);
	DH_free(tdh);
	return 0;
}
