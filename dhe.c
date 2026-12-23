#include <openssl/evp.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <sys/time.h>
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>

#include "dhe.h"

static int connect_to_server(const char *server_ip, unsigned int server_port) {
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

	/* Connect */
	struct timeval start, connect_done;
	gettimeofday(&start, NULL);
	int ret = connect(client_sockfd, (struct sockaddr *) &server_addr, server_len);
	gettimeofday(&connect_done, NULL);
	CHECK(ret >= 0, "connect");

	printf("[client] Connected to %d\n", server_port);
	return client_sockfd;
}

static void mlkem_exchange_client(int sockfd, unsigned char **kem_secret, size_t *kem_secret_len) {
	EVP_PKEY *kem_pkey = EVP_PKEY_Q_keygen(NULL, NULL, "ML-KEM-768");
	CHECK(kem_pkey != NULL, "EVP_PKEY_Q_keygen");

	size_t kem_pub_len = 0;
	CHECK(EVP_PKEY_get_raw_public_key(kem_pkey, NULL, &kem_pub_len) == 1, "EVP_PKEY_get_raw_public_key");
	unsigned char *kem_pub = malloc(kem_pub_len);
	CHECK(kem_pub != NULL, "malloc");
	CHECK(EVP_PKEY_get_raw_public_key(kem_pkey, kem_pub, &kem_pub_len) == 1, "EVP_PKEY_get_raw_public_key");

	uint32_t net_kem_pub_len = htonl((uint32_t)kem_pub_len);
	send_all(sockfd, (const unsigned char *)&net_kem_pub_len, sizeof(net_kem_pub_len));
	send_all(sockfd, kem_pub, kem_pub_len);
	free(kem_pub);

	uint32_t net_kem_ct_len = 0;
	my_receive(sockfd, (unsigned char *)&net_kem_ct_len, sizeof(net_kem_ct_len));
	size_t kem_ct_len = ntohl(net_kem_ct_len);
	CHECK(kem_ct_len > 0 && kem_ct_len <= 4096, "kem_ct_len");
	unsigned char *kem_ct = malloc(kem_ct_len);
	CHECK(kem_ct != NULL, "malloc");
	my_receive(sockfd, kem_ct, (int)kem_ct_len);

	EVP_PKEY_CTX *kem_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, kem_pkey, NULL);
	CHECK(kem_ctx != NULL, "EVP_PKEY_CTX_new_from_pkey");
	CHECK(EVP_PKEY_decapsulate_init(kem_ctx, NULL) == 1, "EVP_PKEY_decapsulate_init");

	*kem_secret_len = 0;
	CHECK(EVP_PKEY_decapsulate(kem_ctx, NULL, kem_secret_len, kem_ct, kem_ct_len) == 1, "EVP_PKEY_decapsulate");
	*kem_secret = malloc(*kem_secret_len);
	CHECK(*kem_secret != NULL, "malloc");
	CHECK(EVP_PKEY_decapsulate(kem_ctx, *kem_secret, kem_secret_len, kem_ct, kem_ct_len) == 1, "EVP_PKEY_decapsulate");

	free(kem_ct);
	EVP_PKEY_CTX_free(kem_ctx);
	EVP_PKEY_free(kem_pkey);
}

static void receive_and_decrypt_file(int sockfd, int file_fd, const char *filename, const unsigned char *key) {
	unsigned char iv[16];
	my_receive(sockfd, iv, sizeof(iv));

	EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
	CHECK(ctx != NULL, "EVP_CIPHER_CTX_new");
	CHECK(EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv) == 1, "EVP_DecryptInit_ex");

	struct timeval transfer_done;
	unsigned char buf[MAXSIZE];
	unsigned char outbuf[MAXSIZE + EVP_MAX_BLOCK_LENGTH];
	int outlen = 0;
	int total = 0;
	ssize_t bytes_read;
	while ((bytes_read = recv(sockfd, buf, sizeof(buf), 0)) > 0) {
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

	// Get fixed parameters and generate DH key pair
	EVP_PKEY *dh_params = __read_pg_from_file("dhparam.pem");
	unsigned char buf_pubkey_ours[256];
	int n = 0;
	EVP_PKEY *dh_pkey = generate_dh_keypair(dh_params, buf_pubkey_ours, &n, "[client]");
	print_hex("[client] Our public key is: ", buf_pubkey_ours, (size_t)n);

	/* Open file and connect */
	int file_fd = open(filename, O_WRONLY | O_CREAT | O_TRUNC, 0644);
	CHECK(file_fd >= 0, "open");
	int client_sockfd = connect_to_server(server_ip, server_port);

	// Exchange DH public keys
	printf("[client] Sending public key...\n");
	int len = send(client_sockfd, buf_pubkey_ours, n, 0);
	CHECK(len >= 0, "send");

	unsigned char buf_pubkey_theirs[256];
	my_receive(client_sockfd, buf_pubkey_theirs, 256);
	printf("[client] Received public key from server...\n");
	print_hex("[client] The received public key is: ", buf_pubkey_theirs, PUB_KEY_LEN);

	unsigned char buf_secret_key[256];
	n = compute_dh_secret(dh_params, dh_pkey, buf_pubkey_theirs, buf_secret_key, sizeof(buf_secret_key));
	printf("[client] Exchanged secret key has %d bytes\n", n);
	print_hex("[client] The exchanged secret key is: ", buf_secret_key, (size_t)n);

	// Post-quantum ML-KEM-768 key exchange
	unsigned char *kem_secret = NULL;
	size_t kem_secret_len = 0;
	mlkem_exchange_client(client_sockfd, &kem_secret, &kem_secret_len);
	printf("[client] ML-KEM-768 shared secret has %zu bytes\n", kem_secret_len);
	print_hex("[client] The ML-KEM-768 shared secret is: ", kem_secret, kem_secret_len);

	// Derive AES-256 key from SHA-256(DH secret || ML-KEM-768 secret), receive IV, and decrypt file
	unsigned char key[EVP_MAX_MD_SIZE];
	derive_aes_key(buf_secret_key, (size_t)n, kem_secret, kem_secret_len, key);
	free(kem_secret);

	receive_and_decrypt_file(client_sockfd, file_fd, filename, key);

	close(file_fd);
	close(client_sockfd);
	EVP_PKEY_free(dh_pkey);
	EVP_PKEY_free(dh_params);
	return 0;
}
