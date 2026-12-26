#include <openssl/evp.h>
#include <openssl/rand.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <fcntl.h>
#include <stdint.h>
#include <unistd.h>

#include "dhe.h"

static int setup_listen_socket(const char *serv_ip, unsigned int serv_port) {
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
	return listen_fd;
}

static void mlkem_exchange_server(int sockfd, unsigned char **kem_secret, size_t *kem_secret_len) {
	uint32_t net_kem_pub_len = 0;
	my_receive(sockfd, (unsigned char *)&net_kem_pub_len, sizeof(net_kem_pub_len));
	size_t kem_pub_len = ntohl(net_kem_pub_len);
	CHECK(kem_pub_len > 0 && kem_pub_len <= 4096, "kem_pub_len");
	unsigned char *kem_pub = malloc(kem_pub_len);
	CHECK(kem_pub != NULL, "malloc");
	my_receive(sockfd, kem_pub, (int)kem_pub_len);

	EVP_PKEY *kem_pkey = EVP_PKEY_new_raw_public_key_ex(NULL, "ML-KEM-768", NULL, kem_pub, kem_pub_len);
	CHECK(kem_pkey != NULL, "EVP_PKEY_new_raw_public_key_ex");
	free(kem_pub);

	EVP_PKEY_CTX *kem_ctx = EVP_PKEY_CTX_new_from_pkey(NULL, kem_pkey, NULL);
	CHECK(kem_ctx != NULL, "EVP_PKEY_CTX_new_from_pkey");
	CHECK(EVP_PKEY_encapsulate_init(kem_ctx, NULL) == 1, "EVP_PKEY_encapsulate_init");

	size_t kem_ct_len = 0;
	*kem_secret_len = 0;
	CHECK(EVP_PKEY_encapsulate(kem_ctx, NULL, &kem_ct_len, NULL, kem_secret_len) == 1, "EVP_PKEY_encapsulate");
	unsigned char *kem_ct = malloc(kem_ct_len);
	*kem_secret = malloc(*kem_secret_len);
	CHECK(kem_ct != NULL && *kem_secret != NULL, "malloc");
	CHECK(EVP_PKEY_encapsulate(kem_ctx, kem_ct, &kem_ct_len, *kem_secret, kem_secret_len) == 1, "EVP_PKEY_encapsulate");

	uint32_t net_kem_ct_len = htonl((uint32_t)kem_ct_len);
	send_all(sockfd, (const unsigned char *)&net_kem_ct_len, sizeof(net_kem_ct_len));
	send_all(sockfd, kem_ct, kem_ct_len);

	free(kem_ct);
	EVP_PKEY_CTX_free(kem_ctx);
	EVP_PKEY_free(kem_pkey);
}

static void encrypt_and_send_file(int sockfd, const char *filename, const unsigned char *key) {
	unsigned char iv[16];
	CHECK(RAND_bytes(iv, sizeof(iv)) == 1, "RAND_bytes");
	send_all(sockfd, iv, sizeof(iv));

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
		send_all(sockfd, outbuf, (size_t)outlen);
		bytes_sent += (size_t)bytes_read;
	}
	CHECK(bytes_read >= 0, "read");

	CHECK(EVP_EncryptFinal_ex(ctx, outbuf, &outlen) == 1, "EVP_EncryptFinal_ex");
	send_all(sockfd, outbuf, (size_t)outlen);

	printf("[server] Encrypted and sent %zu bytes from %s\n", bytes_sent, filename);

	EVP_CIPHER_CTX_free(ctx);
	close(file_fd);
}

static void handle_client(int connect_fd, EVP_PKEY *dh_params, EVP_PKEY *dh_pkey,
			  const unsigned char *buf_pubkey_ours, int pub_len,
			  EVP_PKEY *sig_pkey, const unsigned char *sig_pub_der, size_t sig_pub_len,
			  const char *filename) {
	printf("[server] Got a request...\n");

	// Send server's signature public key (DER, length-prefixed)
	uint32_t net_sig_pub_len = htonl((uint32_t)sig_pub_len);
	send_all(connect_fd, (const unsigned char *)&net_sig_pub_len, sizeof(net_sig_pub_len));
	send_all(connect_fd, sig_pub_der, sig_pub_len);
	printf("[server] Sent signature public key (%zu bytes)...\n", sig_pub_len);

	// Send server's DH public key
	printf("[server] Sending DH public key...\n");
	send_all(connect_fd, buf_pubkey_ours, (size_t)pub_len);

	// Sign (sig_pub_der || buf_pubkey_ours) and send signature (length-prefixed)
	unsigned char *sig = NULL;
	size_t sig_len = 0;
	sign_pubkeys(sig_pkey, sig_pub_der, sig_pub_len, buf_pubkey_ours, (size_t)pub_len, &sig, &sig_len);
	uint32_t net_sig_len = htonl((uint32_t)sig_len);
	send_all(connect_fd, (const unsigned char *)&net_sig_len, sizeof(net_sig_len));
	send_all(connect_fd, sig, sig_len);
	printf("[server] Sent signature (%zu bytes)...\n", sig_len);
	free(sig);

	unsigned char buf_pubkey_theirs[256];
	my_receive(connect_fd, buf_pubkey_theirs, 256);
	printf("[server] Received public key from client...\n");
	print_hex("[server] The received public key is: ", buf_pubkey_theirs, PUB_KEY_LEN);

	unsigned char buf_secret_key[256];
	int n = compute_dh_secret(dh_params, dh_pkey, buf_pubkey_theirs, buf_secret_key, sizeof(buf_secret_key));
	printf("[server] Exchanged secret key has %d bytes\n", n);
	print_hex("[server] The exchanged secret key is: ", buf_secret_key, (size_t)n);

	// Post-quantum ML-KEM-768 key exchange
	unsigned char *kem_secret = NULL;
	size_t kem_secret_len = 0;
	mlkem_exchange_server(connect_fd, &kem_secret, &kem_secret_len);
	printf("[server] ML-KEM-768 shared secret has %zu bytes\n", kem_secret_len);
	print_hex("[server] The ML-KEM-768 shared secret is: ", kem_secret, kem_secret_len);

	// Derive AES-256 key via HKDF-SHA256 from (DH secret || ML-KEM-768 secret), send random IV, and send encrypted file
	unsigned char key[32];
	derive_aes_key(buf_secret_key, (size_t)n, kem_secret, kem_secret_len, key);
	free(kem_secret);

	encrypt_and_send_file(connect_fd, filename, key);
}

int main(int argc, char *argv[]) {
	unsigned int serv_port = 1337;
	char *serv_ip = "127.0.0.1";
	char *filename = "smallfile.dat";
	int rotate_key = 0;

	// get arg params
	int opt = 0;
	while ((opt = getopt(argc, argv, "i:p:f:r")) != -1) {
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
		case 'r':
			rotate_key = 1;
			break;
		default:
			fprintf(stderr, "Usage %s [-i IP] [-p PORT] [-f FILENAME] [-r]\n", argv[0]);
			exit(EXIT_FAILURE);
		}
	}

	// get DH public key using fixed parameters
	EVP_PKEY *dh_params = __read_pg_from_file("dhparam.pem");
	unsigned char buf_pubkey_ours[256];
	int n = 0;
	EVP_PKEY *dh_pkey = generate_dh_keypair(dh_params, buf_pubkey_ours, &n, "[server]");
	print_hex("[server] Our public key is: ", buf_pubkey_ours, (size_t)n);

	// generate ML-DSA-65 key pair for post-quantum server authentication
	EVP_PKEY *sig_pkey = generate_sig_keypair();
	size_t sig_pub_len = 0;
	unsigned char *sig_pub_der = export_pubkey_der(sig_pkey, &sig_pub_len);
	printf("[server] Generated ML-DSA-65 identity key (%zu bytes DER public key)%s\n",
	       sig_pub_len, rotate_key ? " [rotating per connection]" : "");

	int listen_fd = setup_listen_socket(serv_ip, serv_port);

	/* Accept incoming connections */
	while (1) {
		struct sockaddr_in client_addr;
		socklen_t client_len = sizeof(client_addr);
		int connect_fd = accept(listen_fd, (struct sockaddr *) &client_addr, &client_len);
		CHECK(connect_fd >= 0, "accept");

		if (rotate_key) {
			free(sig_pub_der);
			EVP_PKEY_free(sig_pkey);
			sig_pkey = generate_sig_keypair();
			sig_pub_der = export_pubkey_der(sig_pkey, &sig_pub_len);
			printf("[server] Rotated ML-DSA-65 identity key (%zu bytes DER public key)\n", sig_pub_len);
		}

		handle_client(connect_fd, dh_params, dh_pkey, buf_pubkey_ours, n,
			      sig_pkey, sig_pub_der, sig_pub_len, filename);
		close(connect_fd);
	}

	close(listen_fd);
	free(sig_pub_der);
	EVP_PKEY_free(sig_pkey);
	EVP_PKEY_free(dh_pkey);
	EVP_PKEY_free(dh_params);
	return 0;
}
